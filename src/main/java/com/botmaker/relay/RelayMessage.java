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

    // ---- The account socket ({@code /relay/account}). Byte fields are base64url without padding; ids are 26
    // characters of lowercase base32, like a pcId. The phone's messages are parsed; the relay's are only written.

    /** Phone to relay, first message: the Firebase ID token that proves the account. */
    record Auth(String idToken) implements RelayMessage {
        @Override
        public String json() {
            return write("auth", "idToken", idToken);
        }
    }

    /** Phone to relay: a fresh ID token of the same account (every 50 minutes). */
    record Token(String idToken) implements RelayMessage {
        @Override
        public String json() {
            return write("token", "idToken", idToken);
        }
    }

    /**
     * Phone to relay: add this phone to the account as a new device ({@code publicKey}: its raw 32-byte X25519 key,
     * base64url). Stored only once the phone answered the {@link DeviceChallenge}.
     */
    record RegisterDevice(String publicKey, String name) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("register-device");
            out.put("publicKey", publicKey);
            out.put("name", name);
            return out.toString();
        }
    }

    /** Phone to relay: this socket is the account's device {@code deviceId}. */
    record HelloDevice(String deviceId) implements RelayMessage {
        @Override
        public String json() {
            return write("hello-device", "deviceId", deviceId);
        }
    }

    /** Phone to relay: list the account's PCs. The relay answers with a {@link PcList}. */
    record Pcs() implements RelayMessage {
        @Override
        public String json() {
            return write("pcs", null, null);
        }
    }

    /**
     * Phone to relay: ask to join one of the account's PCs. {@code commit} (32 bytes, base64url) is
     * SHA-256("botmaker-commit-v1" || devicePub || salt): the phone fixes its secret salt before it sees the
     * approver's nonce, so a relay that swaps the key cannot try keys until the check code matches.
     */
    record Join(String pcId, String commit) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join");
            out.put("pcId", pcId);
            out.put("commit", commit);
            return out.toString();
        }
    }

    /**
     * Approver (an approved phone, or the PC on its control socket) to relay: it opens a join request with its random
     * 32-byte {@code nonce}. The first to open it alone may answer it; the relay forwards the nonce to the joiner and
     * never stores it.
     */
    record JoinOpen(String requestId, String nonce) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join-open");
            out.put("requestId", requestId);
            out.put("nonce", nonce);
            return out.toString();
        }
    }

    /** Relay to the joiner: the opener's nonce (32 bytes, base64url) for its request. */
    record JoinNonce(String requestId, String nonce) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join-nonce");
            out.put("requestId", requestId);
            out.put("nonce", nonce);
            return out.toString();
        }
    }

    /**
     * Joiner to relay, after its {@link JoinNonce}, and relay to the opener only: the salt (32 bytes, base64url) the
     * commit was made with. The relay forwards it and never stores it.
     */
    record JoinReveal(String requestId, String salt) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join-reveal");
            out.put("requestId", requestId);
            out.put("salt", salt);
            return out.toString();
        }
    }

    /** Phone to relay: approve a join request, with the pairing sealed to the requester's key (base64url). */
    record Approve(String requestId, String sealed) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("approve");
            out.put("requestId", requestId);
            out.put("sealed", sealed);
            return out.toString();
        }
    }

    /** Phone to relay: refuse a join request. */
    record Refuse(String requestId) implements RelayMessage {
        @Override
        public String json() {
            return write("refuse", "requestId", requestId);
        }
    }

    /** Phone to relay: list the account's devices. The relay answers with a {@link DeviceList}. */
    record Devices() implements RelayMessage {
        @Override
        public String json() {
            return write("devices", null, null);
        }
    }

    /** Phone to relay: remove one of the account's devices. */
    record RemoveDevice(String deviceId) implements RelayMessage {
        @Override
        public String json() {
            return write("remove-device", "deviceId", deviceId);
        }
    }

    /**
     * Website to relay: open the catalog bot {@code repo} ({@code owner/name}) on the account's PC {@code pcId}. Needs
     * no device: the browser is never one. {@code repo} is checked by the hub ({@code bad-repo}), empty when absent.
     */
    record Send(String pcId, String repo) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("send");
            out.put("pcId", pcId);
            out.put("repo", repo);
            return out.toString();
        }
    }

    /** Relay to website: the PC got the send (it is online and the bot is on its way to Studio's prompt). */
    record Sent(String pcId) implements RelayMessage {
        @Override
        public String json() {
            return write("sent", "pcId", pcId);
        }
    }

    /** Relay to PC (control socket): the account's owner sent the catalog bot {@code repo} from the website. */
    record OpenBot(String repo) implements RelayMessage {
        @Override
        public String json() {
            return write("open-bot", "repo", repo);
        }
    }

    /** Phone to relay: delete the account and everything the relay keeps for it. */
    record DeleteAccount() implements RelayMessage {
        @Override
        public String json() {
            return write("delete-account", null, null);
        }
    }

    /** Relay to phone: the id of the device just registered. */
    record Device(String deviceId) implements RelayMessage {
        @Override
        public String json() {
            return write("device", "deviceId", deviceId);
        }
    }

    /**
     * Relay to phone: the account's PCs; {@code approved} is about the asking device. The answer to {@link Pcs}, and
     * sent unasked to each of the account's sockets when a PC is claimed or released.
     */
    record PcList(java.util.List<Entry> list) implements RelayMessage {
        public record Entry(String pcId, String name, boolean online, boolean approved) {
        }

        @Override
        public String json() {
            ObjectNode out = start("pcs");
            var array = out.putArray("list");
            for (Entry e : list) {
                array.addObject().put("pcId", e.pcId()).put("name", e.name()).put("online", e.online())
                        .put("approved", e.approved());
            }
            return out.toString();
        }
    }

    /** Relay to the asking phone: its join request is stored and waits for an answer. */
    record JoinPending(String requestId, String pcId) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join-pending");
            out.put("requestId", requestId);
            out.put("pcId", pcId);
            return out.toString();
        }
    }

    /**
     * Relay to the PC and the account's approved devices for it: a device asks to join, with the {@code commit} its
     * {@link Join} carried.
     */
    record JoinRequest(String requestId, String pcId, String deviceId, String deviceName, byte[] publicKey,
                       byte[] commit) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("join-request");
            out.put("requestId", requestId);
            out.put("pcId", pcId);
            out.put("deviceId", deviceId);
            out.put("deviceName", deviceName);
            out.put("publicKey", base64(publicKey));
            out.put("commit", base64(commit));
            return out.toString();
        }
    }

    /**
     * Relay to the device it is sealed to: a pairing (a join answered, a re-key, or one waiting since it was offline).
     * {@code stamp} names this exact blob ({@link com.botmaker.relay.store.Store#stamp}); the phone echoes it in its
     * {@link PairingAck}.
     */
    record Pairing(String pcId, byte[] sealed) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("pairing");
            out.put("pcId", pcId);
            out.put("sealed", base64(sealed));
            out.put("stamp", base64(com.botmaker.relay.store.Store.stamp(sealed)));
            return out.toString();
        }
    }

    /** Relay to the asking phone, if connected: its join request was refused. */
    record JoinRefused(String pcId) implements RelayMessage {
        @Override
        public String json() {
            return write("join-refused", "pcId", pcId);
        }
    }

    /** Relay to phone: the account's devices. */
    record DeviceList(java.util.List<Entry> list) implements RelayMessage {
        public record Entry(String deviceId, String name, java.time.Instant lastSeen) {
        }

        @Override
        public String json() {
            ObjectNode out = start("devices");
            var array = out.putArray("list");
            for (Entry e : list) {
                array.addObject().put("deviceId", e.deviceId()).put("name", e.name())
                        .put("lastSeen", e.lastSeen().toString());
            }
            return out.toString();
        }
    }

    /**
     * Relay to phone or PC: the message of type {@code of} was not done, for {@code reason} (one word, no detail).
     * {@code requestId}, when not null, is the join request the message named, echoed as received
     * ({@code join-open}, {@code join-reveal}, {@code approve}, {@code refuse}); null leaves it out.
     */
    record AccountError(String of, String reason, String requestId) implements RelayMessage {
        AccountError(String of, String reason) {
            this(of, reason, null);
        }

        @Override
        public String json() {
            ObjectNode out = start("error");
            out.put("of", of);
            out.put("reason", reason);
            if (requestId != null) out.put("requestId", requestId);
            return out.toString();
        }
    }

    /**
     * Relay to phone, after {@code register-device} or {@code hello-device}: prove the device key
     * ({@link com.botmaker.relay.auth.DeviceProof}) with an ephemeral X25519 key and a nonce, 32 bytes each.
     */
    record DeviceChallenge(byte[] ePub, byte[] nonce) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("device-challenge");
            out.put("ePub", base64(ePub));
            out.put("nonce", base64(nonce));
            return out.toString();
        }
    }

    /**
     * Phone to relay: the answer to the outstanding {@link DeviceChallenge}. {@code deviceId} is the device's id after
     * {@code hello-device}, the empty string after {@code register-device}; {@code mac} is 32 bytes, base64url.
     */
    record Proof(String deviceId, String mac) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("device-proof");
            out.put("deviceId", deviceId);
            out.put("mac", mac);
            return out.toString();
        }
    }

    /**
     * Phone to relay: the device stored the PC's sealed pairing named by {@code stamp} (the {@link Pairing}'s, 16 bytes
     * base64url); the relay deletes its copy, unless a newer blob replaced it meanwhile.
     */
    record PairingAck(String pcId, String stamp) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("pairing-ack");
            out.put("pcId", pcId);
            out.put("stamp", stamp);
            return out.toString();
        }
    }

    // ---- Account messages on the PC control socket ({@code /relay/pc}). The PC is the pcId it proved with its secret.

    /**
     * PC to relay: make the signed-in account ({@code idToken}, a Firebase ID token) this PC's owner, named
     * {@code name}. Answered {@link Claimed} or {@link ClaimRefused}.
     */
    record Claim(String idToken, String name) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("claim");
            out.put("idToken", idToken);
            out.put("name", name);
            return out.toString();
        }
    }

    /** PC to relay: this PC leaves its owner's account; it must then re-key ({@link RekeyDue}). */
    record Release() implements RelayMessage {
        @Override
        public String json() {
            return write("release", null, null);
        }
    }

    /**
     * PC to relay: the owner's device {@code deviceId} proved over a QR pipe that it holds this PC's pairing, signed in
     * as {@code idToken}'s account. Recorded only when that account owns the PC and the device.
     */
    record DeviceApproved(String deviceId, String idToken) implements RelayMessage {
        @Override
        public String json() {
            ObjectNode out = start("device-approved");
            out.put("deviceId", deviceId);
            out.put("idToken", idToken);
            return out.toString();
        }
    }

    /** PC to relay, after {@link RekeyDue}: the new pairing sealed to each approved device (base64url blobs). */
    record Rekeyed(java.util.List<Entry> sealed) implements RelayMessage {
        public record Entry(String deviceId, String blob) {
        }

        @Override
        public String json() {
            ObjectNode out = start("rekeyed");
            var array = out.putArray("sealed");
            for (Entry e : sealed) array.addObject().put("deviceId", e.deviceId()).put("blob", e.blob());
            return out.toString();
        }
    }

    /** Relay to PC: the claim worked; the account owns this PC. */
    record Claimed() implements RelayMessage {
        @Override
        public String json() {
            return write("claimed", null, null);
        }
    }

    /** Relay to PC: the claim was refused: {@code owned}, {@code bad-token} or {@code accounts-off}. */
    record ClaimRefused(String reason) implements RelayMessage {
        @Override
        public String json() {
            return write("claim-refused", "reason", reason);
        }
    }

    /**
     * Relay to PC: re-key now (new pairing token and relay key), then seal the new pairing to each listed device and
     * send {@link Rekeyed}. Until then no phone socket reaches the PC.
     */
    record RekeyDue(java.util.List<Entry> devices) implements RelayMessage {
        public record Entry(String deviceId, byte[] publicKey) {
        }

        @Override
        public String json() {
            ObjectNode out = start("rekey-due");
            var array = out.putArray("devices");
            for (Entry e : devices) array.addObject().put("deviceId", e.deviceId()).put("publicKey", base64(e.publicKey()));
            return out.toString();
        }
    }

    /** A device name's cap, in characters. */
    int MAX_DEVICE_NAME = 64;
    /** A sealed pairing's cap, in base64url characters (a pairing is a few hundred bytes). */
    int MAX_SEALED = 4096;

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
            case "auth" -> text(node, "idToken").map(Auth::new);
            case "token" -> text(node, "idToken").map(Token::new);
            case "register-device" -> registerDevice(node);
            case "hello-device" -> id(node, "deviceId").map(HelloDevice::new);
            case "pcs" -> Optional.of(new Pcs());
            case "join" -> idAndBytes(node, "pcId", "commit").map(f -> new Join(f[0], f[1]));
            case "join-open" -> idAndBytes(node, "requestId", "nonce").map(f -> new JoinOpen(f[0], f[1]));
            case "join-reveal" -> idAndBytes(node, "requestId", "salt").map(f -> new JoinReveal(f[0], f[1]));
            case "approve" -> approve(node);
            case "refuse" -> id(node, "requestId").map(Refuse::new);
            case "devices" -> Optional.of(new Devices());
            case "remove-device" -> id(node, "deviceId").map(RemoveDevice::new);
            case "send" -> id(node, "pcId").map(pcId -> new Send(pcId, text(node, "repo").orElse("")));
            case "delete-account" -> Optional.of(new DeleteAccount());
            case "device-proof" -> proof(node);
            case "pairing-ack" -> pairingAck(node);
            case "claim" -> claim(node);
            case "release" -> Optional.of(new Release());
            case "device-approved" -> deviceApproved(node);
            case "rekeyed" -> rekeyed(node);
            default -> Optional.empty();
        };
    }

    /** Devices one {@link Rekeyed} may name, at most: an account's device cap. */
    int MAX_REKEYED = com.botmaker.relay.store.Store.MAX_DEVICES_PER_ACCOUNT;

    private static Optional<RelayMessage> pairingAck(JsonNode node) {
        Optional<String> pcId = id(node, "pcId");
        Optional<String> stamp = text(node, "stamp").filter(s -> isBytes(s, com.botmaker.relay.store.Store.STAMP_BYTES));
        if (pcId.isEmpty() || stamp.isEmpty()) return Optional.empty();
        return Optional.of(new PairingAck(pcId.get(), stamp.get()));
    }

    private static Optional<RelayMessage> claim(JsonNode node) {
        Optional<String> idToken = text(node, "idToken");
        Optional<String> name = text(node, "name").filter(RelayMessage::isDeviceName);
        if (idToken.isEmpty() || name.isEmpty()) return Optional.empty();
        return Optional.of(new Claim(idToken.get(), name.get()));
    }

    private static Optional<RelayMessage> deviceApproved(JsonNode node) {
        Optional<String> deviceId = id(node, "deviceId");
        Optional<String> idToken = text(node, "idToken");
        if (deviceId.isEmpty() || idToken.isEmpty()) return Optional.empty();
        return Optional.of(new DeviceApproved(deviceId.get(), idToken.get()));
    }

    /** At most {@link #MAX_REKEYED} entries, each a device id named once and a blob like {@link Approve}'s. */
    private static Optional<RelayMessage> rekeyed(JsonNode node) {
        JsonNode list = node.get("sealed");
        if (list == null || !list.isArray() || list.size() > MAX_REKEYED) return Optional.empty();
        java.util.List<Rekeyed.Entry> entries = new java.util.ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (JsonNode item : list) {
            if (!item.isObject()) return Optional.empty();
            Optional<String> deviceId = id(item, "deviceId");
            Optional<String> blob = text(item, "blob").filter(s -> isBase64Url(s, MAX_SEALED));
            if (deviceId.isEmpty() || blob.isEmpty() || !seen.add(deviceId.get())) return Optional.empty();
            entries.add(new Rekeyed.Entry(deviceId.get(), blob.get()));
        }
        return Optional.of(new Rekeyed(java.util.List.copyOf(entries)));
    }

    private static Optional<RelayMessage> proof(JsonNode node) {
        JsonNode deviceId = node.get("deviceId");
        if (deviceId == null || !deviceId.isTextual()) return Optional.empty();
        String id = deviceId.textValue();
        if (!id.isEmpty() && id(node, "deviceId").isEmpty()) return Optional.empty();
        Optional<String> mac = text(node, "mac").filter(m -> isBytes(m, 32));
        return mac.map(m -> new Proof(id, m));
    }

    /** Bytes of a join's commit, nonce and salt. */
    int JOIN_SECRET_BYTES = 32;

    /** An id field and a {@value #JOIN_SECRET_BYTES}-byte base64url field, both required: {id, bytes}. */
    private static Optional<String[]> idAndBytes(JsonNode node, String idField, String bytesField) {
        Optional<String> id = id(node, idField);
        Optional<String> value = text(node, bytesField).filter(s -> isBytes(s, JOIN_SECRET_BYTES));
        if (id.isEmpty() || value.isEmpty()) return Optional.empty();
        return Optional.of(new String[]{id.get(), value.get()});
    }

    /** Base64url without padding of exactly {@code n} bytes. */
    private static boolean isBytes(String value, int n) {
        return isBase64Url(value, (n * 4 + 2) / 3) && bytes(value).length == n;
    }

    private static Optional<RelayMessage> registerDevice(JsonNode node) {
        Optional<String> key = text(node, "publicKey").filter(k -> isBytes(k, 32));
        Optional<String> name = text(node, "name").filter(RelayMessage::isDeviceName);
        if (key.isEmpty() || name.isEmpty()) return Optional.empty();
        return Optional.of(new RegisterDevice(key.get(), name.get()));
    }

    private static Optional<RelayMessage> approve(JsonNode node) {
        Optional<String> requestId = id(node, "requestId");
        Optional<String> sealed = text(node, "sealed").filter(s -> isBase64Url(s, MAX_SEALED));
        if (requestId.isEmpty() || sealed.isEmpty()) return Optional.empty();
        return Optional.of(new Approve(requestId.get(), sealed.get()));
    }

    /** An id field: 26 characters of lowercase base32, the form {@link Ids} makes. */
    private static Optional<String> id(JsonNode node, String field) {
        return text(node, field).filter(v -> v.length() == 26 && v.chars().allMatch(c -> c >= 'a' && c <= 'z'
                || c >= '2' && c <= '7'));
    }

    /** Base64url without padding, at most {@code max} characters, and decodable. */
    private static boolean isBase64Url(String value, int max) {
        if (value.length() > max || !value.chars().allMatch(c -> c < 128 && Character.isLetterOrDigit(c)
                || c == '-' || c == '_')) {
            return false;
        }
        try {
            Base64.getUrlDecoder().decode(value);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** 1 to {@link #MAX_DEVICE_NAME} characters, none of them a control character. */
    private static boolean isDeviceName(String name) {
        return name.length() <= MAX_DEVICE_NAME && !name.isBlank()
                && name.codePoints().noneMatch(Character::isISOControl);
    }

    /** The bytes of a base64url field {@link #parse} accepted. */
    static byte[] bytes(String base64Url) {
        return Base64.getUrlDecoder().decode(base64Url);
    }

    private static String base64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static ObjectNode start(String type) {
        ObjectNode out = Codec.MAPPER.createObjectNode();
        out.put("type", type);
        out.put("v", VERSION);
        return out;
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
