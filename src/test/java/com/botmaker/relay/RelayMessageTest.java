// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RelayMessageTest {

    private static JsonNode golden() throws IOException {
        try (InputStream in = RelayMessageTest.class.getResourceAsStream("/relay-messages-golden.json")) {
            return new ObjectMapper().readTree(in);
        }
    }

    @Test
    void everyGoldenMessageParsesAndWritesBackExactly() throws IOException {
        JsonNode messages = golden().get("messages");
        assertTrue(messages.size() >= 10);
        for (JsonNode entry : messages) {
            String json = entry.get("json").asText();
            Optional<RelayMessage> parsed = RelayMessage.parse(json);
            assertTrue(parsed.isPresent(), entry.get("name").asText() + " must parse");
            assertEquals(json, parsed.get().json(), entry.get("name").asText());
        }
    }

    @Test
    void everyRejectedInputParsesToEmpty() throws IOException {
        JsonNode rejected = golden().get("rejected");
        assertTrue(rejected.size() >= 6);
        for (JsonNode input : rejected) {
            assertFalse(RelayMessage.parse(input.asText()).isPresent(), input.asText());
        }
    }

    @Test
    void recordsWriteTheirOwnJson() {
        assertEquals("{\"type\":\"incoming\",\"v\":1,\"connId\":\"x\"}", new RelayMessage.Incoming("x").json());
        assertEquals("{\"type\":\"paired\",\"v\":1}", new RelayMessage.Paired("").json());
        assertEquals("{\"type\":\"forget-push\",\"v\":1}", new RelayMessage.ForgetPush().json());
        assertEquals("{\"type\":\"paired\",\"v\":1,\"connId\":\"x\"}", new RelayMessage.Paired("x").json());
        assertEquals("{\"type\":\"register-push\",\"v\":1,\"token\":\"a\\\"b\"}", new RelayMessage.RegisterPush("a\"b").json());
        assertEquals("{\"type\":\"unregister-push\",\"v\":1,\"token\":\"t\"}", new RelayMessage.UnregisterPush("t").json());
        assertEquals(Optional.of(new RelayMessage.UnregisterPush("t")),
                RelayMessage.parse("{\"type\":\"unregister-push\",\"v\":1,\"token\":\"t\"}"));
    }

    @Test
    void pairedWithoutConnIdParsesToAnEmptyConnId() {
        assertEquals(Optional.of(new RelayMessage.Paired("")), RelayMessage.parse("{\"type\":\"paired\",\"v\":1}"));
    }

    @Test
    void pairedWithANullConnIdIsTheEmptyOne() {
        assertEquals(new RelayMessage.Paired(""), new RelayMessage.Paired(null));
        assertEquals("{\"type\":\"paired\",\"v\":1}", new RelayMessage.Paired(null).json());
        assertTrue(RelayMessage.parse("{\"type\":\"paired\",\"v\":1,\"connId\":null}").isEmpty());
    }

    @Test
    void helloSaltMustBeSixteenBytesOfBase64Url() {
        assertTrue(RelayMessage.parse("{\"type\":\"hello\",\"v\":1,\"salt\":\"_-_-_-_-_-_-_-_-_-_-_w\"}").isPresent());
        assertTrue(RelayMessage.parse("{\"type\":\"hello\",\"v\":1,\"salt\":\"AAECAwQFBgcICQoLDA0ODxA\"}").isEmpty(),
                "17 bytes");
        assertTrue(RelayMessage.parse("{\"type\":\"hello\",\"v\":1,\"salt\":\"AAECAwQFBgcICQoLDA0OD/\"}").isEmpty(),
                "base64, not base64url");
    }

    @Test
    void unknownExtraFieldsAreIgnored() {
        assertEquals(Optional.of(new RelayMessage.Wake()), RelayMessage.parse("{\"type\":\"wake\",\"v\":1,\"x\":[1,2]}"));
        assertEquals(Optional.of(new RelayMessage.Refused("c")),
                RelayMessage.parse("{\"extra\":true,\"type\":\"refused\",\"v\":1,\"connId\":\"c\"}"));
    }

    @Test
    void wrongFieldTypesAreRejected() {
        assertTrue(RelayMessage.parse("{\"type\":\"wake\",\"v\":\"1\"}").isEmpty());
        assertTrue(RelayMessage.parse("{\"type\":\"wake\",\"v\":1.0}").isEmpty());
        assertTrue(RelayMessage.parse("{\"type\":\"incoming\",\"v\":1,\"connId\":7}").isEmpty());
        assertTrue(RelayMessage.parse("{\"type\":\"incoming\",\"v\":1,\"connId\":\"\"}").isEmpty());
        assertTrue(RelayMessage.parse("{\"type\":5,\"v\":1}").isEmpty());
        assertTrue(RelayMessage.parse("").isEmpty());
        assertTrue(RelayMessage.parse(null).isEmpty());
        assertTrue(RelayMessage.parse("null").isEmpty());
    }
}
