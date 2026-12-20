// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.MemoryStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegisterHandlerTest {

    private static final Instant T0 = Instant.parse("2026-12-20T10:00:00Z");

    private final HttpClient http = HttpClient.newHttpClient();
    private final ObjectMapper json = new ObjectMapper();

    @AfterEach
    void closeClient() {
        http.close();
    }

    @Test
    void registerReturnsIdAndSecret() throws Exception {
        MutableClock clock = new MutableClock(T0);
        MemoryStore store = new MemoryStore(clock);
        PrintStream realOut = System.out;
        ByteArrayOutputStream logged = new ByteArrayOutputStream();
        HttpResponse<String> response;
        try (RelayServer server = server(store, clock, "127.0.0.1")) {
            System.setOut(new PrintStream(logged, true, StandardCharsets.UTF_8));
            server.start();
            response = register(server, null);
        } finally {
            System.setOut(realOut);
        }

        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));
        JsonNode body = json.readTree(response.body());
        assertEquals(2, body.size(), response.body());
        String pcId = body.get("pcId").asText();
        String pcSecret = body.get("pcSecret").asText();
        assertTrue(pcId.matches("[a-z2-7]{26}"), pcId);
        assertTrue(pcSecret.matches("[A-Za-z0-9_-]{43}"), pcSecret);

        assertTrue(store.checkPc(pcId, Ids.hash(pcSecret)), "the store holds the secret's hash");
        assertFalse(store.checkPc(pcId, pcSecret.getBytes(StandardCharsets.UTF_8)), "not the secret itself");
        assertFalse(logged.toString(StandardCharsets.UTF_8).contains(pcSecret), "the secret is never logged");
    }

    @Test
    void registerIsRateLimited() throws Exception {
        MutableClock clock = new MutableClock(T0);
        try (RelayServer server = server(new MemoryStore(clock), clock, "127.0.0.1")) {
            server.start();
            for (int i = 1; i <= 5; i++) {
                assertEquals(200, register(server, null).statusCode(), "registration " + i);
            }
            assertEquals(429, register(server, null).statusCode(), "the 6th in an hour");

            clock.advance(Duration.ofMinutes(61));
            assertEquals(200, register(server, null).statusCode(), "an hour later");
        }
    }

    @Test
    void theCountIsPerClientBehindTheTrustedProxy() throws Exception {
        MutableClock clock = new MutableClock(T0);
        try (RelayServer server = server(new MemoryStore(clock), clock, "127.0.0.1")) {
            server.start();
            for (int i = 0; i < 5; i++) assertEquals(200, register(server, "203.0.113.1").statusCode());
            assertEquals(429, register(server, "203.0.113.1").statusCode());
            assertEquals(200, register(server, "203.0.113.2").statusCode(), "another client has its own count");
            assertEquals(429, register(server, "10.0.0.1, 203.0.113.1").statusCode(), "only the last hop counts");
        }
    }

    @Test
    void aForwardedForFromAnUntrustedPeerIsIgnored() throws Exception {
        MutableClock clock = new MutableClock(T0);
        // The peer is 127.0.0.1, which is not the trusted proxy here: the header is a forgery to be ignored.
        try (RelayServer server = server(new MemoryStore(clock), clock, "10.9.9.9")) {
            server.start();
            for (int i = 0; i < 5; i++) assertEquals(200, register(server, "203.0.113." + i).statusCode());
            assertEquals(429, register(server, "203.0.113.99").statusCode());
        }
    }

    @Test
    void onlyPostIsAccepted() throws Exception {
        MutableClock clock = new MutableClock(T0);
        try (RelayServer server = server(new MemoryStore(clock), clock, "127.0.0.1")) {
            server.start();
            HttpResponse<String> get = http.send(HttpRequest.newBuilder(uri(server)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(405, get.statusCode());
        }
    }

    @Test
    void cleanupDeletesPcsUnseenFor90Days() throws Exception {
        MutableClock clock = new MutableClock(T0);
        MemoryStore store = new MemoryStore(clock);
        try (RelayServer server = server(store, clock, "127.0.0.1")) {
            store.addPc("old", Ids.hash("o"));
            clock.advance(Duration.ofDays(60));
            store.addPc("newer", Ids.hash("n"));
            clock.advance(Duration.ofDays(31));           // "old" is 91 days unseen, "newer" 31

            server.cleanup();

            assertFalse(store.checkPc("old", Ids.hash("o")));
            assertTrue(store.checkPc("newer", Ids.hash("n")));
        }
    }

    private static RelayServer server(MemoryStore store, MutableClock clock, String trustedProxy) {
        RelayConfig config = new RelayConfig(0, "jdbc:postgresql://localhost/relay", "relay",
                Path.of("/run/secrets/db"), null, 150, trustedProxy);
        return new RelayServer(config, store, clock);
    }

    private static URI uri(RelayServer server) {
        return URI.create("http://127.0.0.1:" + server.port() + "/relay/register");
    }

    private HttpResponse<String> register(RelayServer server, String forwardedFor) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(server)).POST(HttpRequest.BodyPublishers.noBody());
        if (forwardedFor != null) request.header("X-Forwarded-For", forwardedFor);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
