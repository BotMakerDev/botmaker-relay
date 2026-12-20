// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.Base64;
import java.util.Optional;

/**
 * The control messages of the relay, sent as WebSocket text frames. Each is a JSON object with {@code "type"} and
 * {@code "v":1}, then its own fields. {@link #parse} never throws: anything it does not know (another type, another
 * version, a missing field, bad JSON) is {@link Optional#empty()}. Fields it does not know are ignored.
 * The golden file {@code relay-messages-golden.json} pins the exact text; the phone app tests the same file.
 */
public sealed interface RelayMessage {

    int VERSION = 1;

    /** The JSON text of this message: {@code type}, {@code v}, then the fields, in a fixed order. */
    String json();

    /** Relay to PC: a phone waits on data socket {@code connId}. */
    record Incoming(String connId) implements RelayMessage {
        @Override
        public String json() {
            return write("incoming", "connId", connId);
        }
    }

    /** Relay to PC: another PC socket took this PC's place. */
    record Replaced() implements RelayMessage {
        @Override
        public String json() {
            return write("replaced", null, null);
        }
    }

    /**
     * PC to relay with {@code connId}; relay to phone with an empty {@code connId}, which is left out of the JSON.
     * A null {@code connId} is the empty one.
     */
    record Paired(String connId) implements RelayMessage {
        public Paired {
            if (connId == null) connId = "";
        }

        @Override
        public String json() {
            return write("paired", "connId", connId.isEmpty() ? null : connId);
        }
    }

    /** PC to relay: the PC will not serve data socket {@code connId}. */
    record Refused(String connId) implements RelayMessage {
        @Override
        public String json() {
            return write("refused", "connId", connId);
        }
    }

    /** PC to relay: ask for a push to the PC's phones. */
    record Wake() implements RelayMessage {
        @Override
        public String json() {
            return write("wake", null, null);
        }
    }

    /** PC to relay: delete every push registration of this PC (its pairing token was reset). */
    record ForgetPush() implements RelayMessage {
        @Override
        public String json() {
            return write("forget-push", null, null);
        }
    }

    /** Relay to phone: the PC is not connected. */
    record Offline() implements RelayMessage {
        @Override
        public String json() {
            return write("offline", null, null);
        }
    }

    /** Relay to phone: the relay is at a cap. */
    record Busy() implements RelayMessage {
        @Override
        public String json() {
            return write("busy", null, null);
        }
    }

    /** Phone to relay: the FCM token to wake this phone with. */
    record RegisterPush(String token) implements RelayMessage {
        @Override
        public String json() {
            return write("register-push", "token", token);
        }
    }

    /**
     * Phone to relay: forget this FCM token for this socket's PC (the person forgot the PC in the app). Accepted on a
     * paired phone socket only, like {@link RegisterPush}; the token's registrations for other PCs stay.
     */
    record UnregisterPush(String token) implements RelayMessage {
        @Override
        public String json() {
            return write("unregister-push", "token", token);
        }
    }

    /**
     * Relay to the sender of a push change ({@code of}: {@code register-push}, {@code unregister-push} from a phone,
     * {@code forget-push} from a PC): the change is stored.
     */
    record PushAck(String of) implements RelayMessage {
        @Override
        public String json() {
            return write("push-ack", "of", of);
        }
    }

    /**
     * Relay to the sender of a push change: it was not made (the relay is busy, the database failed, or a register is
     * over the PC's cap). The sender tries again later; nothing was dropped silently.
     */
    record PushNack(String of) implements RelayMessage {
        @Override
        public String json() {
            return write("push-nack", "of", of);
        }
    }

    /**
     * First text frame of each side of a data socket: 16 random bytes, base64url without padding. {@link #parse}
     * rejects any other salt. The relay forwards this one message across the pair.
     */
    record Hello(String salt) implements RelayMessage {
        @Override
        public String json() {
            return write("hello", "salt", salt);
        }
    }

    /** Reads one message. Empty when the text is not a valid message of version 1. */
    static Optional<RelayMessage> parse(String json) {
        if (json == null) return Optional.empty();
        JsonNode node;
        try {
            node = Codec.MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            return Optional.empty();
        }
        if (node == null || !node.isObject()) return Optional.empty();
        JsonNode v = node.get("v");
        if (v == null || !v.isIntegralNumber() || !v.canConvertToInt() || v.intValue() != VERSION) {
            return Optional.empty();
        }
        JsonNode type = node.get("type");
        if (type == null || !type.isTextual()) return Optional.empty();
        return switch (type.textValue()) {
            case "incoming" -> text(node, "connId").map(Incoming::new);
            case "replaced" -> Optional.of(new Replaced());
            case "paired" -> paired(node);
            case "refused" -> text(node, "connId").map(Refused::new);
            case "wake" -> Optional.of(new Wake());
            case "forget-push" -> Optional.of(new ForgetPush());
            case "offline" -> Optional.of(new Offline());
            case "busy" -> Optional.of(new Busy());
            case "register-push" -> text(node, "token").map(RegisterPush::new);
            case "unregister-push" -> text(node, "token").map(UnregisterPush::new);
            case "push-ack" -> text(node, "of").map(PushAck::new);
            case "push-nack" -> text(node, "of").map(PushNack::new);
            case "hello" -> text(node, "salt").filter(RelayMessage::isSalt).map(Hello::new);
            default -> Optional.empty();
        };
    }

    /** {@code connId} is optional (the relay's {@code paired} to a phone has none), but a string when present. */
    private static Optional<RelayMessage> paired(JsonNode node) {
        JsonNode connId = node.get("connId");
        if (connId == null) return Optional.of(new Paired(""));
        if (!connId.isTextual()) return Optional.empty();
        return Optional.of(new Paired(connId.textValue()));
    }

    /** 16 bytes as base64url without padding: 22 characters of the URL-safe alphabet. */
    private static boolean isSalt(String salt) {
        if (salt.length() != 22 || !salt.chars().allMatch(c -> Character.isLetterOrDigit(c) && c < 128
                || c == '-' || c == '_')) {
            return false;
        }
        try {
            return Base64.getUrlDecoder().decode(salt).length == 16;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** A required field: a non-empty string. */
    private static Optional<String> text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.textValue().isEmpty()) return Optional.empty();
        return Optional.of(value.textValue());
    }

    private static String write(String type, String field, String value) {
        ObjectNode out = Codec.MAPPER.createObjectNode();
        out.put("type", type);
        out.put("v", VERSION);
        if (field != null && value != null) out.put(field, value);
        return out.toString();
    }

    /** The shared mapper; an interface cannot hold a private field, so a nested holder does. */
    final class Codec {
        private static final ObjectMapper MAPPER = new ObjectMapper();

        private Codec() {
        }
    }
}
