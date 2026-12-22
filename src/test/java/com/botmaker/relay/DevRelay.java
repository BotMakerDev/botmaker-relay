// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.auth.IdTokens;
import com.botmaker.relay.push.NoPush;
import com.botmaker.relay.store.MemoryStore;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A relay to try the phone app's account pages on, with no real account: {@code tools/phone.mjs} of the umbrella starts
 * it. It keeps everything in memory and trusts one key alone, made at its start, with which it signs a test user in for
 * whoever asks {@code GET /token/<user>} on its second port. Both ports are this machine's only.
 *
 * <p>It is test code, so neither the key nor the way to ask for a token is in the relay that ships, which trusts
 * Google's keys.
 *
 * <p>Arguments: the relay's port, the tokens' port, the origin of the app's page.
 */
final class DevRelay {

    static final String PROJECT = "botmaker-dev";
    private static final Pattern USER = Pattern.compile("/token/(test-user-[0-9])");

    private DevRelay() {
    }

    public static void main(String[] args) throws Exception {
        start(Integer.parseInt(args[0]), Integer.parseInt(args[1]), args[2]);
    }

    /** What runs: the relay, and the server that signs test users in. */
    record Running(RelayServer relay, HttpServer tokens) implements AutoCloseable {
        @Override
        public void close() throws Exception {
            tokens.stop(0);
            relay.close();
        }
    }

    static Running start(int port, int tokensPort, String pageOrigin) throws Exception {
        RSAKey key = new RSAKeyGenerator(2048).keyID("dev").generate();
        Clock clock = Clock.systemUTC();
        RelayConfig config = new RelayConfig(port, null, null, null, null, RelayConfig.DEFAULT_TOTAL_MBIT,
                RelayConfig.DEFAULT_TRUSTED_PROXY, null, PROJECT, new AccountOrigins(Set.of(pageOrigin)));
        RelayServer relay = new RelayServer(config, new MemoryStore(clock), clock, Pairings.Timing.DEFAULT,
                Pairings.Caps.of(config.totalMbit()), new NoPush(), Runnable::run,
                new IdTokens(PROJECT, new ImmutableJWKSet<>(new JWKSet(key.toPublicJWK())), clock));
        relay.start();
        HttpServer tokens = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), tokensPort), 0);
        tokens.createContext("/token/", exchange -> {
            Matcher asked = USER.matcher(exchange.getRequestURI().getPath());
            boolean known = asked.matches();
            byte[] said = (known ? token(asked.group(1), key, clock.instant()) : "no such test user")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Access-Control-Allow-Origin", pageOrigin);
            exchange.sendResponseHeaders(known ? 200 : 404, said.length);
            try (var body = exchange.getResponseBody()) {
                body.write(said);
            }
        });
        tokens.start();
        return new Running(relay, tokens);
    }

    /** An ID token of {@code user} as Firebase would write it, an hour long. */
    private static String token(String user, RSAKey key, Instant now) throws IOException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                new JWTClaimsSet.Builder().issuer("https://securetoken.google.com/" + PROJECT).audience(PROJECT)
                        .subject(user).issueTime(Date.from(now.minusSeconds(1)))
                        .expirationTime(Date.from(now.plusSeconds(3600)))
                        .claim("auth_time", now.minusSeconds(1).getEpochSecond()).build());
        try {
            jwt.sign(new RSASSASigner(key));
        } catch (JOSEException e) {
            throw new IOException(e);
        }
        return jwt.serialize();
    }
}
