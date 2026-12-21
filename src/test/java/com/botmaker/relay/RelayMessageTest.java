// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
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

    private static final String ID = "abcdefghijklmnopqrstuvwxyz";
    private static final String KEY = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";   // 32 bytes: an X25519 key
    private static final String MAC = "1vaD5x6JwQK0CblAekA2pos2dPsbG0w1qKrDx6YI9qA";
    /** The first 16 bytes of SHA-256({1, 2}), base64url: the stamp of the blob {1, 2} (computed with Python). */
    private static final String STAMP = "oShx_uIQ-4YZKR6uoZRYHA";

    @Test
    void pcAccountMessagesParseAndWriteBackExactly() {
        for (String json : List.of(
                "{\"type\":\"claim\",\"v\":1,\"idToken\":\"a.b.c\",\"name\":\"Desk\"}",
                "{\"type\":\"release\",\"v\":1}",
                "{\"type\":\"device-approved\",\"v\":1,\"deviceId\":\"" + ID + "\",\"idToken\":\"a.b.c\"}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[{\"deviceId\":\"" + ID + "\",\"blob\":\"" + KEY + "\"}]}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[]}")) {
            Optional<RelayMessage> parsed = RelayMessage.parse(json);
            assertTrue(parsed.isPresent(), json);
            assertEquals(json, parsed.get().json());
        }
        String entry = "{\"deviceId\":\"" + ID + "\",\"blob\":\"" + KEY + "\"}";
        String eleven = String.join(",", java.util.Collections.nCopies(11, entry));
        for (String json : List.of(
                "{\"type\":\"claim\",\"v\":1,\"idToken\":\"a.b.c\"}",
                "{\"type\":\"claim\",\"v\":1,\"idToken\":\"a.b.c\",\"name\":\"\"}",
                "{\"type\":\"claim\",\"v\":1,\"idToken\":\"a.b.c\",\"name\":\"a\\nb\"}",
                "{\"type\":\"device-approved\",\"v\":1,\"deviceId\":\"x\",\"idToken\":\"a.b.c\"}",
                "{\"type\":\"device-approved\",\"v\":1,\"deviceId\":\"" + ID + "\"}",
                "{\"type\":\"rekeyed\",\"v\":1}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":{}}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[{\"deviceId\":\"x\",\"blob\":\"" + KEY + "\"}]}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[{\"deviceId\":\"" + ID + "\",\"blob\":\"a+b/\"}]}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[" + entry + "," + entry + "]}",
                "{\"type\":\"rekeyed\",\"v\":1,\"sealed\":[" + eleven + "]}")) {
            assertTrue(RelayMessage.parse(json).isEmpty(), json);
        }
        assertEquals("{\"type\":\"claimed\",\"v\":1}", new RelayMessage.Claimed().json());
        assertEquals("{\"type\":\"claim-refused\",\"v\":1,\"reason\":\"owned\"}",
                new RelayMessage.ClaimRefused("owned").json());
        assertEquals("{\"type\":\"rekey-due\",\"v\":1,\"devices\":[{\"deviceId\":\"d\",\"publicKey\":\"AQI\"}]}",
                new RelayMessage.RekeyDue(List.of(new RelayMessage.RekeyDue.Entry("d", new byte[]{1, 2}))).json());
    }

    @Test
    void deviceProofMessages() {
        for (String json : List.of(
                "{\"type\":\"device-proof\",\"v\":1,\"deviceId\":\"" + ID + "\",\"mac\":\"" + MAC + "\"}",
                "{\"type\":\"device-proof\",\"v\":1,\"deviceId\":\"\",\"mac\":\"" + MAC + "\"}",
                "{\"type\":\"pairing-ack\",\"v\":1,\"pcId\":\"" + ID + "\",\"stamp\":\"" + STAMP + "\"}")) {
            assertEquals(json, RelayMessage.parse(json).orElseThrow().json());
        }
        for (String json : List.of(
                "{\"type\":\"device-proof\",\"v\":1,\"mac\":\"" + MAC + "\"}",
                "{\"type\":\"device-proof\",\"v\":1,\"deviceId\":\"x\",\"mac\":\"" + MAC + "\"}",
                "{\"type\":\"device-proof\",\"v\":1,\"deviceId\":\"\",\"mac\":\"AAECAw\"}",
                "{\"type\":\"pairing-ack\",\"v\":1}",
                "{\"type\":\"pairing-ack\",\"v\":1,\"pcId\":\"" + ID + "\"}",
                "{\"type\":\"pairing-ack\",\"v\":1,\"pcId\":\"" + ID + "\",\"stamp\":\"AQI\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"AAECAwQFBgcICQoLDA0ODw\",\"name\":\"P\"}")) {
            assertTrue(RelayMessage.parse(json).isEmpty(), json);
        }
        assertEquals("{\"type\":\"device-challenge\",\"v\":1,\"ePub\":\"AQI\",\"nonce\":\"AwQ\"}",
                new RelayMessage.DeviceChallenge(new byte[]{1, 2}, new byte[]{3, 4}).json());
    }

    @Test
    void accountMessagesFromThePhoneParseAndWriteBackExactly() {
        for (String json : List.of(
                "{\"type\":\"auth\",\"v\":1,\"idToken\":\"a.b.c\"}",
                "{\"type\":\"token\",\"v\":1,\"idToken\":\"a.b.c\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + KEY + "\",\"name\":\"Pixel 8\"}",
                "{\"type\":\"hello-device\",\"v\":1,\"deviceId\":\"" + ID + "\"}",
                "{\"type\":\"pcs\",\"v\":1}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "\",\"commit\":\"" + KEY + "\"}",
                "{\"type\":\"join-open\",\"v\":1,\"requestId\":\"" + ID + "\",\"nonce\":\"" + KEY + "\"}",
                "{\"type\":\"join-reveal\",\"v\":1,\"requestId\":\"" + ID + "\",\"salt\":\"" + KEY + "\"}",
                "{\"type\":\"approve\",\"v\":1,\"requestId\":\"" + ID + "\",\"sealed\":\"" + KEY + "\"}",
                "{\"type\":\"refuse\",\"v\":1,\"requestId\":\"" + ID + "\"}",
                "{\"type\":\"devices\",\"v\":1}",
                "{\"type\":\"remove-device\",\"v\":1,\"deviceId\":\"" + ID + "\"}",
                "{\"type\":\"delete-account\",\"v\":1}")) {
            Optional<RelayMessage> parsed = RelayMessage.parse(json);
            assertTrue(parsed.isPresent(), json);
            assertEquals(json, parsed.get().json());
        }
    }

    @Test
    void accountMessagesWithBadFieldsAreRejected() {
        for (String json : List.of(
                "{\"type\":\"auth\",\"v\":1}",
                "{\"type\":\"hello-device\",\"v\":1,\"deviceId\":\"ABC\"}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "x\",\"commit\":\"" + KEY + "\"}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "\"}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "\",\"commit\":\"" + STAMP + "\"}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "\",\"commit\":\"" + KEY + "=\"}",
                "{\"type\":\"join\",\"v\":1,\"pcId\":\"" + ID + "\",\"commit\":\"" + KEY + "AA\"}",
                "{\"type\":\"join-open\",\"v\":1,\"requestId\":\"" + ID + "\"}",
                "{\"type\":\"join-open\",\"v\":1,\"requestId\":\"" + ID + "\",\"nonce\":\"" + STAMP + "\"}",
                "{\"type\":\"join-open\",\"v\":1,\"requestId\":\"x\",\"nonce\":\"" + KEY + "\"}",
                "{\"type\":\"join-reveal\",\"v\":1,\"requestId\":\"" + ID + "\"}",
                "{\"type\":\"join-reveal\",\"v\":1,\"requestId\":\"" + ID + "\",\"salt\":\"a+b/\"}",
                "{\"type\":\"join-reveal\",\"v\":1,\"requestId\":\"" + ID + "\",\"salt\":\"" + STAMP + "\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + KEY + "=\",\"name\":\"P\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"a+b/\",\"name\":\"P\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + KEY + "\",\"name\":\"\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + KEY + "\",\"name\":\"a\\nb\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + KEY + "\",\"name\":\"" + "x".repeat(65) + "\"}",
                "{\"type\":\"register-device\",\"v\":1,\"publicKey\":\"" + "A".repeat(400) + "\",\"name\":\"P\"}",
                "{\"type\":\"approve\",\"v\":1,\"requestId\":\"" + ID + "\"}",
                "{\"type\":\"approve\",\"v\":1,\"requestId\":\"" + ID + "\",\"sealed\":\"" + "A".repeat(6000) + "\"}",
                "{\"type\":\"remove-device\",\"v\":1}")) {
            assertTrue(RelayMessage.parse(json).isEmpty(), json);
        }
    }

    @Test
    void accountMessagesToThePhoneWriteTheirJson() {
        assertEquals("{\"type\":\"device\",\"v\":1,\"deviceId\":\"d\"}", new RelayMessage.Device("d").json());
        assertEquals("{\"type\":\"pcs\",\"v\":1,\"list\":[{\"pcId\":\"p\",\"name\":\"Desk\",\"online\":true,"
                        + "\"approved\":false}]}",
                new RelayMessage.PcList(List.of(new RelayMessage.PcList.Entry("p", "Desk", true, false))).json());
        assertEquals("{\"type\":\"join-pending\",\"v\":1,\"requestId\":\"r\",\"pcId\":\"p\"}",
                new RelayMessage.JoinPending("r", "p").json());
        assertEquals("{\"type\":\"join-request\",\"v\":1,\"requestId\":\"r\",\"pcId\":\"p\",\"deviceId\":\"d\","
                        + "\"deviceName\":\"Pixel\",\"publicKey\":\"AQI\",\"commit\":\"AwQ\"}",
                new RelayMessage.JoinRequest("r", "p", "d", "Pixel", new byte[]{1, 2}, new byte[]{3, 4}).json());
        assertEquals("{\"type\":\"join-nonce\",\"v\":1,\"requestId\":\"r\",\"nonce\":\"" + KEY + "\"}",
                new RelayMessage.JoinNonce("r", KEY).json());
        assertEquals("{\"type\":\"join-reveal\",\"v\":1,\"requestId\":\"r\",\"salt\":\"" + KEY + "\"}",
                new RelayMessage.JoinReveal("r", KEY).json());
        assertEquals("{\"type\":\"error\",\"v\":1,\"of\":\"join-open\",\"reason\":\"taken\"}",
                new RelayMessage.AccountError("join-open", "taken").json());
        assertEquals("{\"type\":\"error\",\"v\":1,\"of\":\"join-open\",\"reason\":\"taken\",\"requestId\":\"r\"}",
                new RelayMessage.AccountError("join-open", "taken", "r").json());
        assertEquals("{\"type\":\"pairing\",\"v\":1,\"pcId\":\"p\",\"sealed\":\"AQI\",\"stamp\":\"" + STAMP + "\"}",
                new RelayMessage.Pairing("p", new byte[]{1, 2}).json());
        assertEquals("{\"type\":\"join-refused\",\"v\":1,\"pcId\":\"p\"}", new RelayMessage.JoinRefused("p").json());
        assertEquals("{\"type\":\"devices\",\"v\":1,\"list\":[{\"deviceId\":\"d\",\"name\":\"Pixel\","
                        + "\"lastSeen\":\"2026-12-20T10:00:00Z\"}]}",
                new RelayMessage.DeviceList(List.of(new RelayMessage.DeviceList.Entry("d", "Pixel",
                        java.time.Instant.parse("2026-12-20T10:00:00Z")))).json());
        assertEquals("{\"type\":\"error\",\"v\":1,\"of\":\"join\",\"reason\":\"refused\"}",
                new RelayMessage.AccountError("join", "refused").json());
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

    @Test
    void sendToMyPcMessages() {
        String send = "{\"type\":\"send\",\"v\":1,\"pcId\":\"" + ID + "\",\"repo\":\"LiQiyeDev/SwordXStaff\"}";
        assertEquals(send, RelayMessage.parse(send).orElseThrow().json());
        assertEquals(new RelayMessage.Send(ID, ""),
                RelayMessage.parse("{\"type\":\"send\",\"v\":1,\"pcId\":\"" + ID + "\"}").orElseThrow(),
                "no repo parses empty: the hub answers bad-repo, not invalid");
        assertTrue(RelayMessage.parse("{\"type\":\"send\",\"v\":1,\"repo\":\"a/b\"}").isEmpty(), "no pcId");
        assertTrue(RelayMessage.parse("{\"type\":\"send\",\"v\":1,\"pcId\":\"short\",\"repo\":\"a/b\"}").isEmpty());
        assertEquals("{\"type\":\"sent\",\"v\":1,\"pcId\":\"" + ID + "\"}", new RelayMessage.Sent(ID).json());
        assertEquals("{\"type\":\"open-bot\",\"v\":1,\"repo\":\"a/b\"}", new RelayMessage.OpenBot("a/b").json());
    }
}
