// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.auth;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;

/**
 * Proof that a socket holds a device's private key (X25519), before the relay lets it speak for that device. The relay
 * sends a fresh ephemeral public key {@code ePub} and a 32-byte {@code nonce}; the device answers
 * {@code mac = HMAC-SHA256(key, nonce || UTF-8(deviceId))} with
 * {@code key = HKDF-SHA256(ikm = X25519(devicePriv, ePub), salt = ePub || devicePub,
 * info = "botmaker-device-proof-v1", length 32)}. The relay computes the same from its ephemeral private key and the
 * device's stored public key. {@code deviceId} is the empty string while registering (no id exists yet). The golden
 * vector {@code device-proof-golden.json} pins it; the phone app tests the same file.
 */
public final class DeviceProof {

    /** Raw X25519 keys are 32 bytes. */
    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 32;
    private static final byte[] INFO = "botmaker-device-proof-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] X509_PREFIX = hex("302a300506032b656e032100");
    private static final byte[] PKCS8_PREFIX = hex("302e020100300506032b656e04220420");
    private static final byte[] BASE_POINT = basePoint();
    private static final SecureRandom RANDOM = new SecureRandom();

    private DeviceProof() {
    }

    /** One challenge: the relay's ephemeral key pair and nonce. Single use; the holder drops it after one check. */
    public static final class Challenge {
        private final PrivateKey ePriv;
        private final byte[] ePub;
        private final byte[] nonce;
        private final Instant created;

        private Challenge(PrivateKey ePriv, byte[] ePub, byte[] nonce, Instant created) {
            this.ePriv = ePriv;
            this.ePub = ePub;
            this.nonce = nonce;
            this.created = created;
        }

        /** A challenge from a fixed ephemeral private key and nonce; for the golden vector. */
        public static Challenge of(byte[] rawEPriv, byte[] nonce, Instant created) {
            return new Challenge(privateKey(rawEPriv), publicKey(rawEPriv), nonce.clone(), created);
        }

        public byte[] ePub() {
            return ePub.clone();
        }

        public byte[] nonce() {
            return nonce.clone();
        }

        public Instant created() {
            return created;
        }

        /**
         * True when {@code mac} proves the private key of {@code devicePub} for {@code deviceId}. Compared in constant
         * time; a malformed or low-order key is false.
         */
        public boolean check(byte[] devicePub, String deviceId, byte[] mac) {
            if (devicePub == null || devicePub.length != KEY_BYTES || mac == null) return false;
            try {
                byte[] shared = agree(ePriv, devicePub);
                byte[] expected = mac(key(shared, ePub, devicePub), nonce, deviceId);
                return MessageDigest.isEqual(expected, mac);
            } catch (IllegalArgumentException e) {
                return false;
            }
        }
    }

    /** A fresh challenge: a new X25519 key pair and a SecureRandom nonce. */
    public static Challenge issue(Instant now) {
        try {
            KeyPair pair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
            byte[] encoded = pair.getPublic().getEncoded();
            byte[] ePub = Arrays.copyOfRange(encoded, encoded.length - KEY_BYTES, encoded.length);
            byte[] nonce = new byte[NONCE_BYTES];
            RANDOM.nextBytes(nonce);
            return new Challenge(pair.getPrivate(), ePub, nonce, now);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 is missing from this JVM", e);
        }
    }

    /** The device's side: the mac it sends for this challenge. For tests and the golden vector. */
    public static byte[] deviceMac(byte[] devicePriv, byte[] devicePub, byte[] ePub, byte[] nonce, String deviceId) {
        return mac(key(x25519(devicePriv, ePub), ePub, devicePub), nonce, deviceId);
    }

    /** The raw public key of a raw private key. */
    public static byte[] publicKey(byte[] rawPriv) {
        return x25519(rawPriv, BASE_POINT);
    }

    /** X25519 of two raw keys; throws {@link IllegalArgumentException} for a bad or low-order key. */
    public static byte[] x25519(byte[] rawPriv, byte[] rawPub) {
        return agree(privateKey(rawPriv), rawPub);
    }

    /** HKDF-SHA256 (RFC 5869) with salt {@code ePub || devicePub} and this proof's info, 32 bytes: one block. */
    static byte[] key(byte[] shared, byte[] ePub, byte[] devicePub) {
        byte[] salt = new byte[ePub.length + devicePub.length];
        System.arraycopy(ePub, 0, salt, 0, ePub.length);
        System.arraycopy(devicePub, 0, salt, ePub.length, devicePub.length);
        byte[] prk = hmac(salt, shared);
        byte[] block = new byte[INFO.length + 1];
        System.arraycopy(INFO, 0, block, 0, INFO.length);
        block[INFO.length] = 1;
        return hmac(prk, block);
    }

    private static byte[] mac(byte[] key, byte[] nonce, String deviceId) {
        byte[] id = deviceId.getBytes(StandardCharsets.UTF_8);
        byte[] message = new byte[nonce.length + id.length];
        System.arraycopy(nonce, 0, message, 0, nonce.length);
        System.arraycopy(id, 0, message, nonce.length, id.length);
        return hmac(key, message);
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is missing from this JVM", e);
        }
    }

    private static byte[] agree(PrivateKey priv, byte[] rawPub) {
        if (rawPub == null || rawPub.length != KEY_BYTES) throw new IllegalArgumentException("not an X25519 key");
        try {
            PublicKey pub = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(concat(X509_PREFIX,
                    rawPub)));
            KeyAgreement agreement = KeyAgreement.getInstance("X25519");
            agreement.init(priv);
            agreement.doPhase(pub, true);
            byte[] shared = agreement.generateSecret();
            int any = 0;
            for (byte b : shared) any |= b;
            if (any == 0) throw new IllegalArgumentException("low-order key");
            return shared;
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("not a usable X25519 key", e);
        }
    }

    private static PrivateKey privateKey(byte[] rawPriv) {
        if (rawPriv == null || rawPriv.length != KEY_BYTES) throw new IllegalArgumentException("not an X25519 key");
        try {
            return KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(concat(PKCS8_PREFIX,
                    rawPriv)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("not a usable X25519 key", e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] basePoint() {
        byte[] u = new byte[KEY_BYTES];
        u[0] = 9;
        return u;
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }
}
