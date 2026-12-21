// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.MemoryStore;
import com.botmaker.relay.store.Store;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RelayServerTest {

    private static final Map<String, String> DB = Map.of(
            "RELAY_DB_URL", "jdbc:postgresql://localhost/relay",
            "RELAY_DB_USER", "relay",
            "RELAY_DB_PASSWORD_FILE", "/run/secrets/db");

    private final HttpClient http = HttpClient.newHttpClient();

    @AfterEach
    void closeClient() {
        http.close();
    }

    @Test
    void healthAnswersOk() throws Exception {
        RelayConfig config = new RelayConfig(0, "jdbc:postgresql://localhost/relay", "relay",
                Path.of("/run/secrets/db"), null, 150, "127.0.0.1");
        try (RelayServer server = new RelayServer(config, new MemoryStore(Clock.systemUTC()))) {
            server.start();
            assertTrue(server.port() > 0);

            HttpResponse<String> health = get(server.port(), "/health");
            assertEquals(200, health.statusCode());
            assertEquals("{\"ok\":true,\"v\":1,\"db\":true,\"accounts\":false,\"keys\":true}", health.body());
            assertTrue(health.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));

            assertEquals(404, get(server.port(), "/nothing").statusCode());
        }
    }

    @Test
    void healthSaysWhenTheDatabaseDoesNotAnswer() throws Exception {
        RelayConfig config = new RelayConfig(0, "jdbc:postgresql://localhost/relay", "relay",
                Path.of("/run/secrets/db"), null, 150, "127.0.0.1");
        Store memory = new MemoryStore(Clock.systemUTC());
        Store down = (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> "reachable".equals(method.getName()) ? false : method.invoke(memory, args));
        try (RelayServer server = new RelayServer(config, down)) {
            server.start();
            HttpResponse<String> health = get(server.port(), "/health");
            assertEquals(200, health.statusCode());
            assertEquals("{\"ok\":false,\"v\":1,\"db\":false,\"accounts\":false,\"keys\":true}", health.body());
        }
    }

    @Test
    void fromEnvAppliesDefaults() {
        RelayConfig config = RelayConfig.fromEnv(DB);
        assertEquals(8095, config.port());
        assertEquals(150, config.totalMbit());
        assertEquals("127.0.0.1", config.trustedProxy());
        assertEquals("jdbc:postgresql://localhost/relay", config.databaseUrl());
        assertEquals("relay", config.databaseUser());
        assertEquals(Path.of("/run/secrets/db"), config.databasePasswordFile());
        assertNull(config.fcmKeyFile());
    }

    @Test
    void firebaseProjectIdIsUnsetByDefaultAndReadFromEnv() {
        assertNull(RelayConfig.fromEnv(DB).firebaseProjectId(), "accounts off");
        Map<String, String> blank = new java.util.HashMap<>(DB);
        blank.put("RELAY_FIREBASE_PROJECT_ID", "  ");
        assertNull(RelayConfig.fromEnv(blank).firebaseProjectId(), "blank is unset");
        Map<String, String> set = new java.util.HashMap<>(DB);
        set.put("RELAY_FIREBASE_PROJECT_ID", "botmaker-pilot");
        assertEquals("botmaker-pilot", RelayConfig.fromEnv(set).firebaseProjectId());
    }

    @Test
    void fromEnvReadsEveryVariable() {
        RelayConfig config = RelayConfig.fromEnv(Map.of(
                "RELAY_PORT", "9000",
                "RELAY_DB_URL", "u",
                "RELAY_DB_USER", "v",
                "RELAY_DB_PASSWORD_FILE", "/p",
                "RELAY_FCM_KEY_FILE", "/k",
                "RELAY_TOTAL_MBIT", "40",
                "RELAY_TRUSTED_PROXY", "10.0.0.1"));
        assertEquals(9000, config.port());
        assertEquals(Path.of("/k"), config.fcmKeyFile());
        assertEquals(40, config.totalMbit());
        assertEquals("10.0.0.1", config.trustedProxy());
    }

    @Test
    void fromEnvNamesTheMissingVariable() {
        for (String missing : DB.keySet()) {
            Map<String, String> env = new java.util.HashMap<>(DB);
            env.remove(missing);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> RelayConfig.fromEnv(env));
            assertTrue(e.getMessage().contains(missing), e.getMessage());
        }
    }

    @Test
    void fromEnvRejectsANumberThatIsNotOne() {
        Map<String, String> env = new java.util.HashMap<>(DB);
        env.put("RELAY_PORT", "abc");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> RelayConfig.fromEnv(env));
        assertTrue(e.getMessage().contains("RELAY_PORT"), e.getMessage());
    }

    @Test
    void fromEnvRejectsANumberOutOfRange() {
        for (Map.Entry<String, String> bad : Map.of(
                "RELAY_PORT", "65536",
                "RELAY_TOTAL_MBIT", "0").entrySet()) {
            assertRejected(bad.getKey(), bad.getValue());
        }
        assertRejected("RELAY_PORT", "-1");
        assertRejected("RELAY_TOTAL_MBIT", "-5");
        assertEquals(0, configWith("RELAY_PORT", "0").port(), "0 asks for any free port");
        assertEquals(65535, configWith("RELAY_PORT", "65535").port());
        assertEquals(1, configWith("RELAY_TOTAL_MBIT", "1").totalMbit());
    }

    private void assertRejected(String name, String value) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> configWith(name, value));
        assertTrue(e.getMessage().contains(name), e.getMessage());
    }

    private static RelayConfig configWith(String name, String value) {
        Map<String, String> env = new java.util.HashMap<>(DB);
        env.put(name, value);
        return RelayConfig.fromEnv(env);
    }

    @Test
    void startFailureLeavesNoServerBehind() throws Exception {
        try (RelayServer first = new RelayServer(new RelayConfig(0, "u", "u", Path.of("/p"), null, 150, "127.0.0.1"),
                new MemoryStore(Clock.systemUTC()))) {
            first.start();
            RelayConfig taken = new RelayConfig(first.port(), "u", "u", Path.of("/p"), null, 150, "127.0.0.1");
            try (RelayServer second = new RelayServer(taken, new MemoryStore(Clock.systemUTC()))) {
                assertThrows(Exception.class, second::start);
                assertThrows(IllegalStateException.class, second::port);
            }
        }
    }

    private HttpResponse<String> get(int port, String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
