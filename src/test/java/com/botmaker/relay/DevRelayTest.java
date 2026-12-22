// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.auth.IdTokens;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DevRelayTest {

    private static final String PAGE = "http://localhost:5199";

    @Test
    void signsATestUserInWithAKeyNoOtherRelayTrusts() throws Exception {
        try (DevRelay.Running running = DevRelay.start(0, 0, PAGE)) {
            HttpResponse<String> answer = get(running, "/token/test-user-1");
            assertEquals(200, answer.statusCode());
            assertEquals(PAGE, answer.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
            assertEquals("test-user-1", SignedJWT.parse(answer.body()).getJWTClaimsSet().getSubject());
            IdTokens another = new IdTokens(DevRelay.PROJECT, new ImmutableJWKSet<>(
                    new JWKSet(new RSAKeyGenerator(2048).keyID("dev").generate().toPublicJWK())), Clock.systemUTC());
            assertTrue(another.verify(answer.body()).isEmpty());
        }
    }

    @Test
    void signsInTestUsersOnly() throws Exception {
        try (DevRelay.Running running = DevRelay.start(0, 0, PAGE)) {
            assertEquals(404, get(running, "/token/somebody").statusCode());
        }
    }

    private static HttpResponse<String> get(DevRelay.Running running, String path) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                    + running.tokens().getAddress().getPort() + path)).build(), HttpResponse.BodyHandlers.ofString());
        }
    }
}
