// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.PairingsTest.Peer;
import com.botmaker.relay.auth.DeviceProof;
import com.botmaker.relay.auth.IdTokens;
import com.botmaker.relay.store.MemoryStore;
import com.botmaker.relay.store.Store;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.eclipse.jetty.websocket.client.ClientUpgradeRequest;
import org.eclipse.jetty.websocket.client.WebSocketClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The account messages on the PC control socket (claim, release, approve, refuse, device-approved, rekeyed) and the
 * re-key gate, end to end: a fake PC, fake phones and a real relay that checks locally signed tokens.
 */
class PcLinkAccountTest {

    private static final String PROJECT = "botmaker-pilot";
    private static final Instant T0 = Instant.parse("2026-12-20T10:00:00Z");
    private static final Pairings.Timing TIMING =
            new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1));

    private static RSAKey signingKey;

    private final ObjectMapper json = new ObjectMapper();
    private final Random random = new Random(17);
    private MutableClock clock;
    private Store store;
    private RelayServer server;
    private WebSocketClient client;

    @BeforeAll
    static void signingKeys() throws JOSEException {
        signingKey = new RSAKeyGenerator(2048).keyID("kid-1").generate();
    }

    /** The store the relay runs on; {@link PcLinkAccountPostgresTest} runs every test again on PostgreSQL. */
    Store newStore(MutableClock clock) throws Exception {
        return new MemoryStore(clock);
    }

    @BeforeEach
    void start() throws Exception {
        clock = new MutableClock(T0);
        store = newStore(clock);
        client = new WebSocketClient();
        client.setIdleTimeout(Duration.ofMinutes(5));
        client.start();
        server = relay(PROJECT);
        server.start();
    }

    private RelayServer relay(String projectId) {
        IdTokens tokens = new IdTokens(PROJECT, new ImmutableJWKSet<SecurityContext>(
                new JWKSet(signingKey.toPublicJWK())), clock);
        return new RelayServer(new RelayConfig(0, "u", "u", Path.of("/p"), null, 150, "127.0.0.1", null, projectId),
                store, clock, TIMING, Pairings.Caps.of(150), new RecordingPush(), Runnable::run, tokens);
    }

    @AfterEach
    void stop() throws Exception {
        client.stop();
        server.close();
    }

    // ---- claim and release

    @Test
    void claimByOwnerSucceeds() throws Exception {
        Pc pc = pc(null);
        pc.control.text(msg("claim", "idToken", "not.a.token", "name", "Desk"));
        assertClaimRefused(pc.control.nextText(), "bad-token");
        assertTrue(store.ownerOf(pc.id).isEmpty());

        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Desk"));
        assertEquals("claimed", type(pc.control.nextText()));
        assertEquals(List.of(new Store.PcRow(pc.id, "Desk", false)), store.pcsOf("uid-a", null));

        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Desk 2"));
        assertEquals("claimed", type(pc.control.nextText()), "the owner claims again: a rename");
        assertEquals(List.of(new Store.PcRow(pc.id, "Desk 2", false)), store.pcsOf("uid-a", null));
    }

    @Test
    void claimAndReleaseTellTheAccountsPhones() throws Exception {
        Phone phone = device("uid-a", "Phone");
        Peer other = signedIn("uid-b");
        Pc pc = pc(null);

        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Desk"));
        assertEquals("claimed", type(pc.control.nextText()));
        JsonNode told = node(phone.peer.nextText());
        assertEquals("pcs", told.get("type").asText());
        assertEquals(1, told.get("list").size());
        JsonNode entry = told.get("list").get(0);
        assertEquals(pc.id, entry.get("pcId").asText());
        assertEquals("Desk", entry.get("name").asText());
        assertTrue(entry.get("online").asBoolean());
        assertFalse(entry.get("approved").asBoolean());

        pc.control.text(msg("release"));
        told = node(phone.peer.nextText());
        assertEquals("pcs", told.get("type").asText());
        assertEquals(0, told.get("list").size());
        roundTrip(other);                                       // its next message is its own answer: it heard neither
    }

    @Test
    void claimOfOwnedPcRefused() throws Exception {
        Pc pc = pc("uid-b");
        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Mine now"));
        assertClaimRefused(pc.control.nextText(), "owned");
        assertEquals(Optional.of("uid-b"), store.ownerOf(pc.id));
        assertEquals(List.of(), store.pcsOf("uid-a", null));

        // The PC gives itself up (Studio's "Remove from my account"): it must re-key, then anyone may claim it.
        pc.control.text(msg("release"));
        JsonNode due = node(pc.control.nextText());
        assertEquals("rekey-due", due.get("type").asText());
        assertEquals(0, due.get("devices").size(), "released: no device keeps it");
        assertTrue(store.ownerOf(pc.id).isEmpty());
        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Mine now"));
        assertEquals("claimed", type(pc.control.nextText()));
        assertEquals(Optional.of("uid-a"), store.ownerOf(pc.id));
    }

    @Test
    void claimRefusedWhenAccountsAreOff() throws Exception {
        server.close();
        server = relay(null);
        server.start();
        Pc pc = pc(null);
        pc.control.text(msg("claim", "idToken", token("uid-a"), "name", "Desk"));
        assertClaimRefused(pc.control.nextText(), "accounts-off");
        assertTrue(store.ownerOf(pc.id).isEmpty());
    }

    // ---- approvals

    @Test
    void deviceApprovedNeedsSameUid() throws Exception {
        Pc pc = pc("uid-a");
        String first = store.addDevice("uid-a", keys().pub, "First").orElseThrow();
        String second = store.addDevice("uid-a", keys().pub, "Second").orElseThrow();
        String theirs = store.addDevice("uid-b", keys().pub, "Theirs").orElseThrow();

        pc.control.text(msg("device-approved", "deviceId", first, "idToken", token("uid-b")));   // B's token
        pc.control.text(msg("device-approved", "deviceId", theirs, "idToken", token("uid-b")));  // not the owner
        pc.control.text(msg("device-approved", "deviceId", first, "idToken", "not.a.token"));
        pc.control.text(msg("device-approved", "deviceId", second, "idToken", token("uid-a")));
        eventually(() -> store.isApproved(pc.id, second));
        // The PC's messages run in order: the three before were refused.
        assertFalse(store.isApproved(pc.id, first));
        assertFalse(store.isApproved(pc.id, theirs));
    }

    @Test
    void pcAnswersJoinRequestsOfItsOwnOnly() throws Exception {
        Pc pc = pc("uid-a");
        Pc other = pc("uid-a");
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc);

        byte[] sealed = bytes(80);
        other.control.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        JsonNode error = node(other.control.nextText());
        assertEquals("error", error.get("type").asText(), "not its request: it cannot open it");
        assertEquals("unknown-request", error.get("reason").asText());
        openAndReveal(pc, requestId, joiner);
        other.control.text(msg("approve", "requestId", requestId, "sealed", b64(sealed)));   // not its request
        other.control.text(msg("refuse", "requestId", requestId));
        pc.control.text(msg("approve", "requestId", requestId, "sealed", b64(sealed)));
        JsonNode pairing = node(joiner.peer.nextText());
        assertEquals("pairing", pairing.get("type").asText(), "another PC's answers changed nothing");
        assertEquals(pc.id, pairing.get("pcId").asText());
        assertEquals(b64(sealed), pairing.get("sealed").asText());
        assertEquals(b64(Store.stamp(sealed)), pairing.get("stamp").asText());
        assertTrue(store.isApproved(pc.id, joiner.id));

        Phone refused = device("uid-a", "refused");
        String refusedId = join(refused, pc);
        open(pc, refusedId, refused);
        pc.control.text(msg("refuse", "requestId", refusedId));
        JsonNode answer = node(refused.peer.nextText());
        assertEquals("join-refused", answer.get("type").asText());
        assertEquals(pc.id, answer.get("pcId").asText());
        assertFalse(store.isApproved(pc.id, refused.id));
    }

    @Test
    void phoneAnswerFindsItsRequestInTheStore() throws Exception {
        Pc pc = pc("uid-a");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        // Asked before a relay restart: this relay never fanned it out, only the store holds it.
        String requestId = store.addJoin("uid-a", pc.id, joiner.id, bytes(32)).orElseThrow().requestId();

        String nonce = b64(bytes(32));
        approver.peer.text(msg("join-open", "requestId", requestId, "nonce", nonce));
        assertEquals(nonce, node(joiner.peer.nextText()).get("nonce").asText());
        joiner.peer.text(msg("join-reveal", "requestId", requestId, "salt", b64(bytes(32))));
        assertEquals("join-reveal", type(approver.peer.nextText()));
        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()));
        assertTrue(store.isApproved(pc.id, joiner.id));
    }

    @Test
    void pcCanOpenAndAnswer() throws Exception {
        Pc pc = pc("uid-a");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc);
        assertEquals("join-request", type(approver.peer.nextText()));

        open(pc, requestId, joiner);
        assertEquals("pc", store.joinOf("uid-a", requestId).orElseThrow().opener());
        approver.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        JsonNode taken = node(approver.peer.nextText());
        assertEquals("taken", taken.get("reason").asText(), "the PC opened it first");
        pc.control.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));   // before the reveal
        server.pairings().flushStore();
        assertFalse(store.isApproved(pc.id, joiner.id), "approve before the reveal is ignored");
        reveal(joiner, requestId, pc);
        approver.peer.text(msg("refuse", "requestId", requestId));
        assertEquals("not-opener", node(approver.peer.nextText()).get("reason").asText());
        pc.control.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()));
        assertTrue(store.isApproved(pc.id, joiner.id));

        // The PC opens another request, then its control socket goes: the request goes and the joiner hears it.
        Phone second = device("uid-a", "second");
        String secondId = join(second, pc);
        open(pc, secondId, second);
        pc.control.session.close();
        pc.control.awaitClose();
        JsonNode refused = node(second.peer.nextText());
        assertEquals("join-refused", refused.get("type").asText(), refused.toString());
        assertEquals(pc.id, refused.get("pcId").asText());
        assertTrue(store.joinOf("uid-a", secondId).isEmpty());
    }

    // ---- the re-key gate

    @Test
    void rekeyDueBlocksPhoneSocketsUntilRekeyed() throws Exception {
        Pc pc = pc("uid-a");
        pc.control.session.close();
        pc.control.awaitClose();
        Keys keep = keys();
        String kept = store.addDevice("uid-a", keep.pub, "Kept").orElseThrow();
        String gone = store.addDevice("uid-a", keys().pub, "Gone").orElseThrow();
        store.approve(pc.id, kept);
        store.approve(pc.id, gone);
        store.removeDevice("uid-a", gone);

        Peer control = control(pc);
        JsonNode due = node(control.nextText());
        assertEquals("rekey-due", due.get("type").asText());
        assertEquals(1, due.get("devices").size());
        assertEquals(kept, due.get("devices").get(0).get("deviceId").asText());
        assertEquals(b64(keep.pub), due.get("devices").get(0).get("publicKey").asText());

        Peer early = phone(pc.id);
        assertEquals("busy", type(early.nextText()), "no phone reaches a PC that must re-key");
        early.awaitClose();

        control.text(rekeyed(Map.of(kept, bytes(60))));
        eventually(() -> !store.rekeyDue(pc.id));
        server.pairings().flushStore();       // the gate opens just after the mark clears, on the same store task
        Peer later = phone(pc.id);
        assertEquals("incoming", type(control.nextText()), "re-keyed: phones reach it again");
        assertEquals(1, later.closed.getCount());
    }

    @Test
    void rekeyedStoresSealedForEachDevice() throws Exception {
        Pc pc = pc("uid-a");
        pc.control.session.close();
        pc.control.awaitClose();
        Phone live = device("uid-a", "live");
        String offline = store.addDevice("uid-a", keys().pub, "offline").orElseThrow();
        String unapproved = store.addDevice("uid-a", keys().pub, "unapproved").orElseThrow();
        String theirs = store.addDevice("uid-b", keys().pub, "theirs").orElseThrow();
        String gone = store.addDevice("uid-a", keys().pub, "gone").orElseThrow();
        for (String d : List.of(live.id, offline, gone)) store.approve(pc.id, d);
        store.removeDevice("uid-a", gone);

        Peer control = control(pc);
        assertEquals("rekey-due", type(control.nextText()));
        byte[] toLive = bytes(70);
        byte[] toOffline = bytes(71);
        control.text(rekeyed(Map.of(live.id, toLive, offline, toOffline, unapproved, bytes(72), theirs,
                bytes(73))));

        JsonNode pairing = node(live.peer.nextText());
        assertEquals("pairing", pairing.get("type").asText(), "a connected device gets it at once");
        assertEquals(pc.id, pairing.get("pcId").asText());
        assertEquals(b64(toLive), pairing.get("sealed").asText());
        assertEquals(b64(Store.stamp(toLive)), pairing.get("stamp").asText());
        eventually(() -> !store.rekeyDue(pc.id));
        assertEquals(1, store.sealedFor("uid-a", offline).size());
        assertArrayEquals(toOffline, store.sealedFor("uid-a", offline).getFirst().getValue());
        assertEquals(List.of(), store.sealedFor("uid-a", unapproved), "not approved for the PC");
        assertEquals(List.of(), store.sealedFor("uid-b", theirs), "another account's device");

        // The ack names the blob: a wrong stamp deletes nothing, the right one does.
        live.peer.text(msg("pairing-ack", "pcId", pc.id, "stamp", b64(Store.stamp(bytes(5)))));
        roundTrip(live.peer);
        assertEquals(1, store.sealedFor("uid-a", live.id).size());
        live.peer.text(msg("pairing-ack", "pcId", pc.id, "stamp", pairing.get("stamp").asText()));
        roundTrip(live.peer);
        assertEquals(List.of(), store.sealedFor("uid-a", live.id));

        // A rekeyed nobody asked for is ignored.
        control.text(rekeyed(Map.of(offline, bytes(74))));
        server.pairings().flushStore();
        assertArrayEquals(toOffline, store.sealedFor("uid-a", offline).getFirst().getValue());
    }

    @Test
    void removeWhileOfflineRekeysOnNextConnect() throws Exception {
        Pc pc = pc("uid-a");
        pc.control.session.close();
        pc.control.awaitClose();
        Phone remover = device("uid-a", "remover");
        Phone removed = device("uid-a", "removed");
        store.approve(pc.id, remover.id);
        store.approve(pc.id, removed.id);

        remover.peer.text(msg("remove-device", "deviceId", removed.id));
        assertEquals("devices", type(remover.peer.nextText()));
        removed.peer.awaitClose();

        Peer control = control(pc);
        JsonNode due = node(control.nextText());
        assertEquals("rekey-due", due.get("type").asText(), "the first thing the PC hears");
        assertEquals(1, due.get("devices").size());
        assertEquals(remover.id, due.get("devices").get(0).get("deviceId").asText());
        Peer oldKey = phone(pc.id);           // the removed phone, back with the old pairing
        assertEquals("busy", type(oldKey.nextText()));

        control.text(rekeyed(Map.of(remover.id, bytes(50))));
        assertEquals("pairing", type(remover.peer.nextText()));
        eventually(() -> !store.rekeyDue(pc.id));
    }

    @Test
    void removeWhileConnectedRekeysAtOnce() throws Exception {
        Pc pc = pc("uid-a");
        Phone remover = device("uid-a", "remover");
        Phone removed = device("uid-a", "removed");
        store.approve(pc.id, remover.id);
        store.approve(pc.id, removed.id);
        // A phone on the old pairing, its pipe open.
        Peer piped = phone(pc.id);
        String connId = node(pc.control.nextText()).get("connId").asText();
        Peer data = data(pc, connId);
        pc.control.text(msg("paired", "connId", connId));
        assertEquals("paired", type(piped.nextText()));

        remover.peer.text(msg("remove-device", "deviceId", removed.id));
        JsonNode due = node(pc.control.nextText());
        assertEquals("rekey-due", due.get("type").asText());
        assertEquals(1, due.get("devices").size());
        piped.awaitClose();
        data.awaitClose();
        Peer early = phone(pc.id);
        assertEquals("busy", type(early.nextText()));

        pc.control.text(rekeyed(Map.of(remover.id, bytes(50))));
        eventually(() -> !store.rekeyDue(pc.id));
        server.pairings().flushStore();       // the gate opens just after the mark clears, on the same store task
        phone(pc.id);
        assertEquals("incoming", type(pc.control.nextText()));
    }

    @Test
    void approveWhileRekeyDueIsIgnored() throws Exception {
        Pc pc = pc("uid-a");
        Phone remover = device("uid-a", "remover");
        Phone removed = device("uid-a", "removed");
        store.approve(pc.id, remover.id);
        store.approve(pc.id, removed.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc);
        assertEquals("join-request", type(remover.peer.nextText()), "an approved phone hears it too");
        openAndReveal(pc, requestId, joiner);
        remover.peer.text(msg("remove-device", "deviceId", removed.id));
        assertEquals("devices", type(remover.peer.nextText()));
        assertEquals("rekey-due", type(pc.control.nextText()));

        // Sealed with the pairing the PC is about to drop: refused until it re-keyed.
        pc.control.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        pc.control.text(msg("device-approved", "deviceId", joiner.id, "idToken", token("uid-a")));
        pc.control.text(rekeyed(Map.of(remover.id, bytes(50))));
        assertEquals("pairing", type(remover.peer.nextText()));
        server.accounts().flush();
        assertFalse(store.isApproved(pc.id, joiner.id));

        pc.control.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()), "after the re-key the request is still there");
    }

    // ---- helpers

    private record Phone(Peer peer, String id, byte[] priv, byte[] pub) {
    }

    private record Pc(Peer control, String id, String secret) {
    }

    private record Keys(byte[] priv, byte[] pub) {
    }

    private String rekeyed(Map<String, byte[]> sealed) {
        ObjectNode out = json.createObjectNode();
        out.put("type", "rekeyed");
        out.put("v", 1);
        var list = out.putArray("sealed");
        sealed.forEach((deviceId, blob) -> list.addObject().put("deviceId", deviceId).put("blob", b64(blob)));
        return out.toString();
    }

    private void eventually(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > end) throw new AssertionError("not within 5 s");
            Thread.sleep(10);
        }
    }

    private void assertClaimRefused(String text, String reason) throws Exception {
        JsonNode node = node(text);
        assertEquals("claim-refused", node.get("type").asText(), text);
        assertEquals(reason, node.get("reason").asText(), text);
    }

    private void roundTrip(Peer peer) throws Exception {
        peer.text(msg("devices"));
        assertEquals("devices", type(peer.nextText()));
    }

    private Keys keys() {
        byte[] priv = bytes(32);
        return new Keys(priv, DeviceProof.publicKey(priv));
    }

    /** A signed-in phone with a new device registered, its key proved. */
    private Phone device(String uid, String name) throws Exception {
        Keys keys = keys();
        Peer peer = signedIn(uid);
        peer.text(msg("register-device", "publicKey", b64(keys.pub), "name", name));
        JsonNode c = node(peer.nextText());
        assertEquals("device-challenge", c.get("type").asText(), c.toString());
        byte[] ePub = Base64.getUrlDecoder().decode(c.get("ePub").asText());
        byte[] nonce = Base64.getUrlDecoder().decode(c.get("nonce").asText());
        peer.text(msg("device-proof", "deviceId", "", "mac",
                b64(DeviceProof.deviceMac(keys.priv, keys.pub, ePub, nonce, ""))));
        JsonNode device = node(peer.nextText());
        assertEquals("device", device.get("type").asText(), device.toString());
        return new Phone(peer, device.get("deviceId").asText(), keys.priv, keys.pub);
    }

    /** A registered PC, owned by {@code uid} (null: by nobody), its control socket open. */
    private Pc pc(String uid) throws Exception {
        String pcId = Ids.pcId();
        String secret = Ids.secret();
        store.addPc(pcId, Ids.hash(secret));
        if (uid != null) assertTrue(store.claimPc(pcId, uid, "Desk"));
        Pc pc = new Pc(null, pcId, secret);
        return new Pc(control(pc), pcId, secret);
    }

    private Peer control(Pc pc) throws Exception {
        return connect("/relay/pc", Map.of("Authorization", "Bearer " + pc.secret, "X-Pc-Id", pc.id));
    }

    private Peer data(Pc pc, String connId) throws Exception {
        return connect("/relay/pc/" + connId, Map.of("Authorization", "Bearer " + pc.secret, "X-Pc-Id", pc.id));
    }

    private Peer phone(String pcId) throws Exception {
        return connect("/relay/phone/" + pcId, Map.of());
    }

    private Peer connect(String path, Map<String, String> headers) throws Exception {
        Peer peer = new Peer();
        ClientUpgradeRequest request = new ClientUpgradeRequest(uri(path));
        headers.forEach(request::setHeader);
        client.connect(peer, request).get(5, TimeUnit.SECONDS);
        return peer;
    }

    /** {@code joiner} asks to join; the PC hears it. Answers the request id. */
    private String join(Phone joiner, Pc pc) throws Exception {
        String commit = b64(bytes(32));
        joiner.peer.text(msg("join", "pcId", pc.id, "commit", commit));
        JsonNode pending = node(joiner.peer.nextText());
        assertEquals("join-pending", pending.get("type").asText(), pending.toString());
        String requestId = pending.get("requestId").asText();
        JsonNode request = node(pc.control.nextText());
        assertEquals("join-request", request.get("type").asText());
        assertEquals(requestId, request.get("requestId").asText());
        assertEquals(commit, request.get("commit").asText());
        return requestId;
    }

    /** The PC opens the request; the joiner hears the nonce. */
    private void open(Pc pc, String requestId, Phone joiner) throws Exception {
        String nonce = b64(bytes(32));
        pc.control.text(msg("join-open", "requestId", requestId, "nonce", nonce));
        JsonNode got = node(joiner.peer.nextText());
        assertEquals("join-nonce", got.get("type").asText(), got.toString());
        assertEquals(requestId, got.get("requestId").asText());
        assertEquals(nonce, got.get("nonce").asText());
    }

    /** The joiner reveals its salt; the PC hears it. */
    private void reveal(Phone joiner, String requestId, Pc pc) throws Exception {
        String salt = b64(bytes(32));
        joiner.peer.text(msg("join-reveal", "requestId", requestId, "salt", salt));
        JsonNode got = node(pc.control.nextText());
        assertEquals("join-reveal", got.get("type").asText(), got.toString());
        assertEquals(requestId, got.get("requestId").asText());
        assertEquals(salt, got.get("salt").asText());
    }

    private void openAndReveal(Pc pc, String requestId, Phone joiner) throws Exception {
        open(pc, requestId, joiner);
        reveal(joiner, requestId, pc);
    }

    private Peer signedIn(String uid) throws Exception {
        Peer peer = new Peer();
        client.connect(peer, new ClientUpgradeRequest(uri("/relay/account"))).get(5, TimeUnit.SECONDS);
        peer.text(msg("auth", "idToken", token(uid)));
        roundTrip(peer);
        return peer;
    }

    private String token(String uid) throws JOSEException {
        Instant now = clock.instant();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("https://securetoken.google.com/" + PROJECT)
                .audience(PROJECT)
                .subject(uid)
                .issueTime(Date.from(now.minusSeconds(60)))
                .expirationTime(Date.from(now.plus(Duration.ofHours(1))))
                .claim("auth_time", now.minusSeconds(120).getEpochSecond())
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("kid-1").build(), claims);
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }

    private String msg(String type, String... fields) {
        ObjectNode out = json.createObjectNode();
        out.put("type", type);
        out.put("v", 1);
        for (int i = 0; i < fields.length; i += 2) out.put(fields[i], fields[i + 1]);
        return out.toString();
    }

    private JsonNode node(String text) throws Exception {
        return json.readTree(text);
    }

    private String type(String text) throws Exception {
        return node(text).get("type").asText();
    }

    private byte[] bytes(int n) {
        byte[] out = new byte[n];
        random.nextBytes(out);
        return out;
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private URI uri(String path) {
        return URI.create("ws://127.0.0.1:" + server.port() + path);
    }
}
