// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.auth;

import com.botmaker.relay.MutableClock;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdTokensTest {

    private static final String PROJECT = "botmaker-pilot";
    private static final String ISSUER = "https://securetoken.google.com/" + PROJECT;
    private static final Instant NOW = Instant.parse("2026-12-20T12:00:00Z");

    private static RSAKey signingKey;
    private static RSAKey otherKey;

    private final MutableClock clock = new MutableClock(NOW);
    private final IdTokens tokens = new IdTokens(PROJECT, new ImmutableJWKSet<SecurityContext>(
            new JWKSet(signingKey.toPublicJWK())), clock);

    @BeforeAll
    static void keys() throws JOSEException {
        signingKey = new RSAKeyGenerator(2048).keyID("kid-1").generate();
        otherKey = new RSAKeyGenerator(2048).keyID("kid-1").generate();
    }

    /** The claims of a good token: issued a minute ago, signed in an hour ago, valid for another hour. */
    private static JWTClaimsSet.Builder good() {
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .audience(PROJECT)
                .subject("uid-123")
                .issueTime(Date.from(NOW.minusSeconds(60)))
                .expirationTime(Date.from(NOW.plusSeconds(3600)))
                .claim("auth_time", NOW.minusSeconds(3600).getEpochSecond());
    }

    private static String sign(JWTClaimsSet claims, RSAKey key, String kid) throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private static String sign(JWTClaimsSet claims) throws JOSEException {
        return sign(claims, signingKey, "kid-1");
    }

    @Test
    void acceptsValidToken() throws Exception {
        IdTokens.Verified verified = tokens.verify(sign(good().build())).orElseThrow();
        assertEquals("uid-123", verified.uid());
        assertEquals(NOW.plusSeconds(3600), verified.expires());
        assertEquals(Instant.ofEpochSecond(NOW.minusSeconds(3600).getEpochSecond()), verified.authTime(),
                "when the user last signed in");
    }

    @Test
    void keysFailingUntilATokenIsCheckedAgain() throws Exception {
        boolean[] down = {true};
        JWKSource<SecurityContext> flaky = (selector, context) -> {
            if (down[0]) throw new KeySourceException("unreachable");
            return selector.select(new JWKSet(signingKey.toPublicJWK()));
        };
        IdTokens checker = new IdTokens(PROJECT, flaky, clock);
        assertFalse(checker.keysFailing(), "no token yet");

        assertTrue(checker.verify(sign(good().build())).isEmpty());
        assertTrue(checker.keysFailing());

        down[0] = false;
        assertTrue(checker.verify(sign(good().build())).isPresent());
        assertFalse(checker.keysFailing());
    }

    @Test
    void rejectsWrongAudience() throws Exception {
        assertTrue(tokens.verify(sign(good().audience("another-project").build())).isEmpty());
    }

    @Test
    void rejectsWrongIssuer() throws Exception {
        assertTrue(tokens.verify(sign(good().issuer("https://securetoken.google.com/another").build())).isEmpty());
        assertTrue(tokens.verify(sign(good().issuer("https://accounts.google.com").build())).isEmpty());
    }

    @Test
    void rejectsExpired() throws Exception {
        String token = sign(good().expirationTime(Date.from(NOW.minusSeconds(120))).build());
        assertTrue(tokens.verify(token).isEmpty());
    }

    @Test
    void expiryFollowsTheInjectedClock() throws Exception {
        String token = sign(good().build());
        assertTrue(tokens.verify(token).isPresent());
        clock.advance(Duration.ofSeconds(3600 + 61));
        assertTrue(tokens.verify(token).isEmpty());
    }

    @Test
    void allowsSixtySecondsOfClockSkewOnExpiry() throws Exception {
        assertTrue(tokens.verify(sign(good().expirationTime(Date.from(NOW.minusSeconds(30))).build())).isPresent());
    }

    @Test
    void rejectsBadSignature() throws Exception {
        assertTrue(tokens.verify(sign(good().build(), otherKey, "kid-1")).isEmpty());
    }

    @Test
    void rejectsUnknownKeyId() throws Exception {
        assertTrue(tokens.verify(sign(good().build(), signingKey, "kid-unknown")).isEmpty());
    }

    @Test
    void rejectsEmptySub() throws Exception {
        assertTrue(tokens.verify(sign(good().subject("").build())).isEmpty());
        assertTrue(tokens.verify(sign(new JWTClaimsSet.Builder(good().build()).subject(null).build())).isEmpty());
    }

    @Test
    void rejectsSubLongerThan128() throws Exception {
        assertTrue(tokens.verify(sign(good().subject("u".repeat(129)).build())).isEmpty());
        assertTrue(tokens.verify(sign(good().subject("u".repeat(128)).build())).isPresent());
    }

    @Test
    void rejectsIssuedInTheFuture() throws Exception {
        assertTrue(tokens.verify(sign(good().issueTime(Date.from(NOW.plusSeconds(300))).build())).isEmpty());
        assertTrue(tokens.verify(sign(good().issueTime(Date.from(NOW.plusSeconds(30))).build())).isPresent(),
                "within the skew");
    }

    @Test
    void rejectsMissingIssueTime() throws Exception {
        assertTrue(tokens.verify(sign(new JWTClaimsSet.Builder(good().build()).issueTime(null).build())).isEmpty());
    }

    @Test
    void rejectsMissingAuthTime() throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(ISSUER).audience(PROJECT).subject("uid-123")
                .issueTime(Date.from(NOW.minusSeconds(60))).expirationTime(Date.from(NOW.plusSeconds(3600))).build();
        assertTrue(tokens.verify(sign(claims)).isEmpty());
    }

    @Test
    void rejectsAuthTimeInTheFuture() throws Exception {
        String token = sign(good().claim("auth_time", NOW.plusSeconds(300).getEpochSecond()).build());
        assertTrue(tokens.verify(token).isEmpty());
    }

    @Test
    void rejectsAnAlgorithmOtherThanRs256() throws Exception {
        SignedJWT hs = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("kid-1").build(), good().build());
        hs.sign(new MACSigner(new byte[32]));
        assertTrue(tokens.verify(hs.serialize()).isEmpty());

        assertTrue(tokens.verify(new PlainJWT(good().build()).serialize()).isEmpty(), "alg none");
    }

    @Test
    void rejectsAMissingKeyId() throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), good().build());
        jwt.sign(new RSASSASigner(signingKey));
        assertTrue(tokens.verify(jwt.serialize()).isEmpty());
    }

    /** Firebase's rule is aud == project id; a token that also names another audience is not for this project alone. */
    @Test
    void rejectsAnAudienceListWithAnotherEntry() throws Exception {
        assertTrue(tokens.verify(sign(good().audience(List.of(PROJECT, "another-project")).build())).isEmpty());
        assertTrue(tokens.verify(sign(good().audience(List.of("another-project", PROJECT)).build())).isEmpty());
        assertTrue(tokens.verify(sign(good().audience(List.of(PROJECT)).build())).isPresent());
    }

    @Test
    void rejectsANullOrBlankProjectId() {
        ImmutableJWKSet<SecurityContext> keys = new ImmutableJWKSet<>(new JWKSet(signingKey.toPublicJWK()));
        assertThrows(IllegalArgumentException.class, () -> new IdTokens(null, keys, clock));
        assertThrows(IllegalArgumentException.class, () -> new IdTokens("", keys, clock));
        assertThrows(IllegalArgumentException.class, () -> new IdTokens("  ", keys, clock));
    }

    /** Runs {@code body} with stdout captured and returns what it printed. */
    private static String captured(Runnable body) {
        PrintStream original = System.out;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
        try {
            body.run();
        } finally {
            System.setOut(original);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static long count(String text, String needle) {
        return text.lines().filter(line -> line.contains(needle)).count();
    }

    @Test
    void aRateLimitedKeyRefetchIsNeverLogged() throws Exception {
        IdTokens limited = new IdTokens(PROJECT, (selector, context) -> {
            throw new RateLimitReachedException();
        }, clock);
        String token = sign(good().build());
        String log = captured(() -> {
            for (int i = 0; i < 5; i++) assertTrue(limited.verify(token).isEmpty());
        });
        assertEquals("", log);
    }

    @Test
    void aKeyFetchFailureIsLoggedAtMostOncePerMinuteWithTheClassOnly() throws Exception {
        IdTokens failing = new IdTokens(PROJECT, (selector, context) -> {
            throw new KeySourceException("secret-detail");
        }, clock);
        String token = sign(good().build());
        String first = captured(() -> {
            for (int i = 0; i < 5; i++) assertTrue(failing.verify(token).isEmpty());
        });
        assertEquals(1, count(first, "id-token-keys-unavailable"), first);
        assertTrue(first.contains("KeySourceException"), first);
        assertTrue(!first.contains("secret-detail") && !first.contains(token), first);

        clock.advance(Duration.ofSeconds(30));
        assertEquals(0, count(captured(() -> failing.verify(token)), "id-token-keys-unavailable"));
        clock.advance(Duration.ofSeconds(31));
        assertEquals(1, count(captured(() -> failing.verify(token)), "id-token-keys-unavailable"));
    }

    @Test
    void rejectsGarbage() {
        assertTrue(tokens.verify("").isEmpty());
        assertTrue(tokens.verify("not a jwt").isEmpty());
        assertTrue(tokens.verify("a.b.c").isEmpty());
        assertEquals(Optional.empty(), tokens.verify(null));
    }
}
