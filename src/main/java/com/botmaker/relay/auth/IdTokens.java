// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.auth;

import com.botmaker.relay.RelayServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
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

    /**
     * A token that passed every rule.
     *
     * @param uid     the Firebase user id ({@code sub}); the account's key in the relay
     * @param expires when the token stops being valid
     */
    public record Verified(String uid, Instant expires) {
    }

    private final String projectId;
    private final Clock clock;
    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    /**
     * @param projectId the Firebase project id (the token's audience)
     * @param keys      where the signing keys come from; {@link #remote} for production, a local set in tests
     * @param clock     the time every check uses
     */
    public IdTokens(String projectId, JWKSource<SecurityContext> keys, Clock clock) {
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
            JWKSource<SecurityContext> keys = JWKSourceBuilder.<SecurityContext>create(URI.create(JWKS_URL).toURL())
                    .cache(KEYS_TTL_MILLIS, KEYS_REFRESH_TIMEOUT_MILLIS)
                    .rateLimited(true)
                    .retrying(true)
                    .build();
            return new IdTokens(projectId, keys, clock);
        } catch (MalformedURLException e) {
            throw new IllegalStateException("The Firebase key URL is not a URL", e);
        }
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
            return check(claims);
        } catch (KeySourceException e) {
            RelayServer.log("id-token-keys-unavailable", Map.of("error", e.getClass().getSimpleName()));
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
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
        if (Instant.ofEpochSecond(seconds.longValue()).isAfter(limit)) return Optional.empty();
        return Optional.of(new Verified(uid, expires.toInstant()));
    }
}
