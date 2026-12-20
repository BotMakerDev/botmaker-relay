// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.time.Instant;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceProofTest {

    private static final Instant NOW = Instant.parse("2026-12-20T12:00:00Z");

    private static JsonNode golden() throws Exception {
        try (InputStream in = DeviceProofTest.class.getResourceAsStream("/device-proof-golden.json")) {
            return new ObjectMapper().readTree(in);
        }
    }

    private static byte[] b(JsonNode node, String field) {
        return Base64.getUrlDecoder().decode(node.get(field).asText());
    }

    @Test
    void goldenVectorMatches() throws Exception {
        JsonNode g = golden();
        assertArrayEquals(b(g, "devicePub"), DeviceProof.publicKey(b(g, "devicePriv")));
        assertArrayEquals(b(g, "ePub"), DeviceProof.publicKey(b(g, "ePriv")));
        assertArrayEquals(b(g, "shared"), DeviceProof.x25519(b(g, "devicePriv"), b(g, "ePub")));
        assertArrayEquals(b(g, "shared"), DeviceProof.x25519(b(g, "ePriv"), b(g, "devicePub")));
        assertArrayEquals(b(g, "key"), DeviceProof.key(b(g, "shared"), b(g, "ePub"), b(g, "devicePub")));
        for (JsonNode proof : g.get("proofs")) {
            String deviceId = proof.get("deviceId").asText();
            byte[] mac = b(proof, "mac");
            assertArrayEquals(mac, DeviceProof.deviceMac(b(g, "devicePriv"), b(g, "devicePub"), b(g, "ePub"),
                    b(g, "nonce"), deviceId), proof.get("name").asText());
            DeviceProof.Challenge challenge = DeviceProof.Challenge.of(b(g, "ePriv"), b(g, "nonce"), NOW);
            assertArrayEquals(b(g, "ePub"), challenge.ePub());
            assertTrue(challenge.check(b(g, "devicePub"), deviceId, mac), proof.get("name").asText());
        }
    }

    @Test
    void wrongKeyOrIdOrNonceFails() throws Exception {
        JsonNode g = golden();
        byte[] otherPriv = new byte[32];
        otherPriv[0] = 9;
        byte[] otherPub = DeviceProof.publicKey(otherPriv);
        DeviceProof.Challenge challenge = DeviceProof.issue(NOW);
        String id = "q4ahxk2m7rbn3cwyd5fej6gtpa";
        byte[] good = DeviceProof.deviceMac(b(g, "devicePriv"), b(g, "devicePub"), challenge.ePub(), challenge.nonce(),
                id);
        assertTrue(challenge.check(b(g, "devicePub"), id, good));
        byte[] wrongKey = DeviceProof.deviceMac(otherPriv, otherPub, challenge.ePub(), challenge.nonce(), id);
        assertFalse(challenge.check(b(g, "devicePub"), id, wrongKey), "made with another private key");
        assertFalse(challenge.check(otherPub, id, good), "checked against another stored key");
        assertFalse(challenge.check(b(g, "devicePub"), "aaaaaaaaaaaaaaaaaaaaaaaaaa", good), "another device id");
        assertFalse(DeviceProof.issue(NOW).check(b(g, "devicePub"), id, good), "another challenge");
        assertFalse(challenge.check(new byte[32], id, good), "a low-order key never passes");
        assertFalse(challenge.check(new byte[5], id, good), "a key of the wrong size never passes");
    }

    @Test
    void challengesAreFresh() {
        DeviceProof.Challenge a = DeviceProof.issue(NOW);
        DeviceProof.Challenge b = DeviceProof.issue(NOW);
        assertEquals(32, a.ePub().length);
        assertEquals(32, a.nonce().length);
        assertFalse(java.util.Arrays.equals(a.ePub(), b.ePub()));
        assertFalse(java.util.Arrays.equals(a.nonce(), b.nonce()));
    }
}
