// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.auth;

import com.botmaker.relay.RelayServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.net.MalformedURLException;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Checks a Firebase ID token the way Firebase documents it: RS256 with a known {@code kid}; {@code exp} in the future,
 * {@code iat} and {@code auth_time} in the past; {@code aud} the project id; {@code iss}
 * {@code https://securetoken.google.com/<project>}; {@code sub} non-empty and at most 128 characters. A clock skew of 60
 * seconds is allowed on every time check. The token is the only thing that proves who a phone is, so a token that fails
 * any rule gives {@link Optional#empty()}, with no hint which rule.
 *
 * <p>It never logs a token or a claim. The one thing it logs is that the key set could not be fetched (the exception
 * class), because that is the relay's fault and not the caller's.
 */
public final class IdTokens {

    /** Google's public keys for Firebase ID tokens. */
    static final String JWKS_URL =
            "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

    private static final int SKEW_SECONDS = 60;
    private static final int MAX_SUB_LENGTH = 128;
    /** How long a fetched key set is kept. A token with a key id not in it makes one rate-limited refetch. */
    private static final long KEYS_TTL_MILLIS = 60 * 60 * 1000L;
    private static final long KEYS_REFRESH_TIMEOUT_MILLIS = 15 * 1000L;
    /** Nimbus's own 500 ms is too tight for a cold TLS fetch from the Pi; a timeout leaves the cache empty for 30 s. */
    private static final int FETCH_CONNECT_TIMEOUT_MILLIS = 2000;
    private static final int FETCH_READ_TIMEOUT_MILLIS = 3000;
    /** Google's key set is about 1.5 KB; 50 KB is room to spare and still a hard stop. */
    private static final int FETCH_SIZE_LIMIT_BYTES = 50 * 1024;
    private static final long KEY_LOG_INTERVAL_MILLIS = 60 * 1000L;

    /**
     * A token that passed every rule.
     *
     * @param uid     the Firebase user id ({@code sub}); the account's key in the relay
     * @param expires  when the token stops being valid
     * @param authTime when the user last signed in ({@code auth_time}); a refreshed token keeps the old value
     */
    public record Verified(String uid, Instant expires, Instant authTime) {
    }

    private final String projectId;
    private final Clock clock;
    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    private final AtomicLong lastKeyFailureLog = new AtomicLong(Long.MIN_VALUE / 2);
    private volatile boolean keysFailing;

    /**
     * @param projectId the Firebase project id (the token's audience)
     * @param keys      where the signing keys come from; {@link #remote} for production, a local set in tests
     * @param clock     the time every check uses
     */
    public IdTokens(String projectId, JWKSource<SecurityContext> keys, Clock clock) {
        if (projectId == null || projectId.isBlank()) {
            throw new IllegalArgumentException("The Firebase project id must not be empty");
        }
        this.projectId = projectId;
        this.clock = clock;
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        DefaultJWTClaimsVerifier<SecurityContext> claims = new DefaultJWTClaimsVerifier<>(
                Set.of(projectId),
                new JWTClaimsSet.Builder().issuer("https://securetoken.google.com/" + projectId).build(),
                Set.of("exp", "iat", "sub", "auth_time"),
                Set.of()) {
            /** The expiry check reads the same clock as the rest. */
            @Override
            protected Date currentTime() {
                return Date.from(IdTokens.this.clock.instant());
            }
        };
        claims.setMaxClockSkew(SKEW_SECONDS);
        processor.setJWTClaimsSetVerifier(claims);
    }

    /** A checker that fetches Google's key set over HTTPS and keeps it for an hour. */
    public static IdTokens remote(String projectId, Clock clock) {
        try {
            DefaultResourceRetriever retriever = new DefaultResourceRetriever(
                    FETCH_CONNECT_TIMEOUT_MILLIS, FETCH_READ_TIMEOUT_MILLIS, FETCH_SIZE_LIMIT_BYTES);
            JWKSource<SecurityContext> keys = JWKSourceBuilder.<SecurityContext>create(URI.create(JWKS_URL).toURL(), retriever)
                    .cache(KEYS_TTL_MILLIS, KEYS_REFRESH_TIMEOUT_MILLIS)
                    .rateLimited(true)
                    .retrying(true)
                    .build();
            return new IdTokens(projectId, keys, clock);
        } catch (MalformedURLException e) {
            throw new IllegalStateException("The Firebase key URL is not a URL", e);
        }
    }

    /**
     * Whether the last attempt to get Google's signing keys failed and no token has been checked against them since:
     * sign-ins fail meanwhile. False before the first token. For {@code /health}.
     */
    public boolean keysFailing() {
        return keysFailing;
    }

    /** The user the token proves, or empty when the token fails any rule. */
    public Optional<Verified> verify(String jwt) {
        if (jwt == null || jwt.isBlank()) return Optional.empty();
        try {
            SignedJWT signed = SignedJWT.parse(jwt);
            if (!JWSAlgorithm.RS256.equals(signed.getHeader().getAlgorithm()) || signed.getHeader().getKeyID() == null) {
                return Optional.empty();
            }
            JWTClaimsSet claims = processor.process(signed, null);
            keysFailing = false;
            return check(claims);
        } catch (RateLimitReachedException e) {
            // Any caller can cause this with a token naming an unknown kid; it says nothing about the key fetch.
            return Optional.empty();
        } catch (KeySourceException e) {
            keysFailing = true;
            logKeyFailure(e);
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /** Logs a failed key fetch at most once a minute, so a run of failures cannot fill the log. */
    private void logKeyFailure(KeySourceException e) {
        long now = clock.millis();
        long previous = lastKeyFailureLog.get();
        if (now - previous >= KEY_LOG_INTERVAL_MILLIS && lastKeyFailureLog.compareAndSet(previous, now)) {
            RelayServer.log("id-token-keys-unavailable", Map.of("error", e.getClass().getSimpleName()));
        }
    }

    /** The rules the nimbus verifier does not cover; it has already checked signature, issuer, audience and expiry. */
    private Optional<Verified> check(JWTClaimsSet claims) {
        List<String> audience = claims.getAudience();
        String uid = claims.getSubject();
        Date issued = claims.getIssueTime();
        Date expires = claims.getExpirationTime();
        Object authTime = claims.getClaim("auth_time");
        if (!List.of(projectId).equals(audience)) return Optional.empty();
        if (uid == null || uid.isEmpty() || uid.length() > MAX_SUB_LENGTH) return Optional.empty();
        if (issued == null || expires == null || !(authTime instanceof Number seconds)) return Optional.empty();
        Instant limit = clock.instant().plusSeconds(SKEW_SECONDS);
        if (issued.toInstant().isAfter(limit)) return Optional.empty();
        Instant signedIn = Instant.ofEpochSecond(seconds.longValue());
        if (signedIn.isAfter(limit)) return Optional.empty();
        return Optional.of(new Verified(uid, expires.toInstant(), signedIn));
    }
}
