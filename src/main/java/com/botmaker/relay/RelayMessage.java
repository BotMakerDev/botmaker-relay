// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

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

    /** PC to relay with {@code connId}; relay to phone with an empty {@code connId}, which is left out of the JSON. */
    record Paired(String connId) implements RelayMessage {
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

    /** First text frame of each side of a data socket: 16 random bytes, base64url without padding. */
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
            case "paired" -> Optional.of(new Paired(node.path("connId").isTextual() ? node.get("connId").textValue() : ""));
            case "refused" -> text(node, "connId").map(Refused::new);
            case "wake" -> Optional.of(new Wake());
            case "offline" -> Optional.of(new Offline());
            case "busy" -> Optional.of(new Busy());
            case "register-push" -> text(node, "token").map(RegisterPush::new);
            case "hello" -> text(node, "salt").map(Hello::new);
            default -> Optional.empty();
        };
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
