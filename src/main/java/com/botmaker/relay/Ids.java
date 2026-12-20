// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/** Makes and hashes the identities a PC registers with. */
public final class Ids {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

    private Ids() {
    }

    /** 128 random bits as 26 lowercase base32 characters (RFC 4648 alphabet, no padding). */
    public static String pcId() {
        byte[] bits = new byte[16];
        RANDOM.nextBytes(bits);
        StringBuilder out = new StringBuilder(26);
        int buffer = 0;
        int held = 0;
        for (byte b : bits) {
            buffer = (buffer << 8) | (b & 0xFF);
            held += 8;
            while (held >= 5) {
                out.append(BASE32.charAt((buffer >> (held - 5)) & 31));
                held -= 5;
            }
        }
        if (held > 0) out.append(BASE32.charAt((buffer << (5 - held)) & 31));
        return out.toString();
    }

    /** A device id: 128 random bits in the same form as a PC id. It names a signed-in phone and is not a secret: the account's other devices and its PCs see it. */
    public static String deviceId() {
        return pcId();
    }

    /** A join request id: 128 random bits in the same form as a PC id. */
    public static String joinId() {
        return pcId();
    }

    /** 256 random bits as 43 base64url characters, no padding. */
    public static String secret() {
        byte[] bits = new byte[32];
        RANDOM.nextBytes(bits);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bits);
    }

    /** SHA-256 of the secret's text: the only form of it the relay keeps. */
    public static byte[] hash(String secret) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing from this JVM", e);
        }
    }
}
