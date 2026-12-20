// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdsTest {

    @Test
    void pcIdIs26LowercaseBase32Characters() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String id = Ids.pcId();
            assertTrue(id.matches("[a-z2-7]{26}"), id);
            seen.add(id);
        }
        assertEquals(200, seen.size());
    }

    @Test
    void secretIs43Base64UrlCharacters() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String secret = Ids.secret();
            assertTrue(secret.matches("[A-Za-z0-9_-]{43}"), secret);
            seen.add(secret);
        }
        assertEquals(200, seen.size());
    }

    @Test
    void hashIsSha256OfTheSecretText() {
        // SHA-256("abc"), the FIPS 180-2 test vector.
        byte[] expected = java.util.HexFormat.of()
                .parseHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assertArrayEquals(expected, Ids.hash("abc"));
    }
}
