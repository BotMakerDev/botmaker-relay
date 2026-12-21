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
import org.eclipse.jetty.websocket.api.StatusCode;
import org.eclipse.jetty.websocket.api.exceptions.UpgradeException;
import org.eclipse.jetty.websocket.client.ClientUpgradeRequest;
import org.eclipse.jetty.websocket.client.WebSocketClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/** The account socket end to end: fake phones and a fake PC talk to a real relay that checks locally signed tokens. */
class AccountSocketTest {

    private static final String PROJECT = "botmaker-pilot";
    private static final Instant T0 = Instant.parse("2026-12-20T10:00:00Z");
    private static final Pairings.Timing TIMING =
            new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1));

    private static RSAKey signingKey;

    private final ObjectMapper json = new ObjectMapper();
    private final Random random = new Random(11);
    private MutableClock clock;
    private Store store;
    private RelayServer server;
    private WebSocketClient client;

    @BeforeAll
    static void signingKeys() throws JOSEException {
        signingKey = new RSAKeyGenerator(2048).keyID("kid-1").generate();
    }

    /** The store the relay runs on; {@link AccountSocketPostgresTest} runs every test again on PostgreSQL. */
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

    // ---- authentication and token lifetime

    @Test
    void healthSaysAccountsAreOn() throws Exception {
        HttpResponse<String> health = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/health")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals("{\"ok\":true,\"v\":1,\"db\":true,\"accounts\":true,\"keys\":true}", health.body());
    }

    @Test
    void firstMessageMustBeAuth() throws Exception {
        Peer early = account();
        early.text(msg("pcs"));
        early.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, early.closeCode);

        Peer forged = account();
        forged.text(msg("auth", "idToken", "not.a.token"));
        forged.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, forged.closeCode);

        Peer silent = account();
        clock.advance(Duration.ofSeconds(9));
        server.accounts().sweep();
        assertTrue(silent.got.isEmpty() && silent.closed.getCount() == 1, "still within 10 s");
        clock.advance(Duration.ofSeconds(2));
        server.accounts().sweep();
        silent.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, silent.closeCode);

        Peer good = signedIn("uid-a");
        good.text(msg("pcs"));
        assertEquals("pcs", type(good.nextText()));
    }

    @Test
    void closesFiveMinutesAfterTokenExpiry() throws Exception {
        Peer stale = signedIn("uid-a");
        Peer refreshed = signedIn("uid-a");
        Peer impostor = signedIn("uid-a");

        clock.advance(Duration.ofMinutes(50));
        refreshed.text(msg("token", "idToken", token("uid-a", clock.instant().plus(Duration.ofHours(1)))));
        impostor.text(msg("token", "idToken", token("uid-b", clock.instant().plus(Duration.ofHours(1)))));
        impostor.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, impostor.closeCode, "a token of another account");
        roundTrip(refreshed);

        clock.advance(Duration.ofMinutes(10 + 4));          // T0 + 1 h 4 min: the first token expired 4 min ago
        server.accounts().sweep();
        stale.text(msg("pcs"));
        assertEquals("pcs", type(stale.nextText()), "open within the 5 minutes");

        clock.advance(Duration.ofMinutes(2));
        server.accounts().sweep();
        stale.awaitClose();
        refreshed.text(msg("pcs"));
        assertEquals("pcs", type(refreshed.nextText()), "the fresh token keeps it open");
        assertEquals(1, refreshed.closed.getCount());
    }

    @Test
    void routedOnlyWhenAccountsAreOn() throws Exception {
        server.close();
        server = relay(null);
        server.start();
        try {
            client.connect(new Peer(), new ClientUpgradeRequest(uri("/relay/account"))).get(5, TimeUnit.SECONDS);
            fail("the account socket must not exist without a Firebase project");
        } catch (ExecutionException e) {
            assertEquals(404, assertInstanceOf(UpgradeException.class, e.getCause()).getResponseStatusCode());
        }
    }

    @Test
    void theWebsiteMayOpenIt() throws Exception {
        Peer page = accountFrom("https://botmakerhub.com");
        page.text(msg("auth", "idToken", token("uid-a", clock.instant().plus(Duration.ofHours(1)))));
        roundTrip(page);
        page.text(msg("pcs"));
        assertEquals("pcs", type(page.nextText()));
    }

    @Test
    void anotherSiteIsRefusedBeforeTheUpgrade() throws Exception {
        try {
            accountFrom("https://evil.example");
            fail("a page of another site must not open the account socket");
        } catch (ExecutionException e) {
            assertEquals(403, assertInstanceOf(UpgradeException.class, e.getCause()).getResponseStatusCode());
        }
    }

    // ---- send to my PC (the website; no device)

    @Test
    void sendReachesTheOwnedOnlinePc() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Peer page = signedIn("uid-a");
        page.text(msg("send", "pcId", pc.id(), "repo", "LiQiyeDev/SwordXStaff"));
        JsonNode sent = node(page.nextText());
        assertEquals("sent", sent.get("type").asText(), sent.toString());
        assertEquals(pc.id(), sent.get("pcId").asText());
        assertEquals(node("{\"type\":\"open-bot\",\"v\":1,\"repo\":\"LiQiyeDev/SwordXStaff\"}"),
                node(pc.control().nextText()));
    }

    @Test
    void sendToAnotherAccountsOrAnUnknownPcIsNotYours() throws Exception {
        Pc theirs = pc("uid-b", "Theirs");
        Peer page = signedIn("uid-a");
        page.text(msg("send", "pcId", theirs.id(), "repo", "LiQiyeDev/SwordXStaff"));
        assertReason(page.nextText(), "send", "not-yours");
        page.text(msg("send", "pcId", Ids.pcId(), "repo", "LiQiyeDev/SwordXStaff"));
        assertReason(page.nextText(), "send", "not-yours");
    }

    @Test
    void sendToAnOfflinePcIsOffline() throws Exception {
        String pcId = Ids.pcId();
        store.addPc(pcId, Ids.hash(Ids.secret()));
        assertTrue(store.claimPc(pcId, "uid-a", "Laptop"));
        Peer page = signedIn("uid-a");
        page.text(msg("send", "pcId", pcId, "repo", "LiQiyeDev/SwordXStaff"));
        assertReason(page.nextText(), "send", "offline");
    }

    @Test
    void badRepoIsRefusedAndNothingReachesThePc() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Peer page = signedIn("uid-a");
        for (String repo : new String[]{"a/b/c", "../x", "x/..", "x/.", "", "-x/y", "x", "x y/z"}) {
            page.text(msg("send", "pcId", pc.id(), "repo", repo));
            assertReason(page.nextText(), "send", "bad-repo");
        }
        page.text(msg("send", "pcId", pc.id(), "repo", "LiQiyeDev/Google.Sign-In_2"));
        assertEquals("sent", type(page.nextText()));
        assertEquals("LiQiyeDev/Google.Sign-In_2", node(pc.control().nextText()).get("repo").asText(),
                "the PC heard only the good one");
    }

    @Test
    void secondSendToOnePcWithin30sIsBusy() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Peer page = signedIn("uid-a");
        page.text(msg("send", "pcId", pc.id(), "repo", "LiQiyeDev/SwordXStaff"));
        assertEquals("sent", type(page.nextText()));
        page.text(msg("send", "pcId", pc.id(), "repo", "LiQiyeDev/SwordXStaff"));
        assertReason(page.nextText(), "send", "busy");
        clock.advance(SendCaps.PER_PC_EVERY);
        page.text(msg("send", "pcId", pc.id(), "repo", "LiQiyeDev/SwordXStaff"));
        assertEquals("sent", type(page.nextText()));
    }

    @Test
    void oversizeFrameClosesTheSocket() throws Exception {
        Peer phone = signedIn("uid-a");
        phone.text(msg("token", "idToken", "x".repeat(Pairings.MAX_TEXT + 1)));
        phone.awaitClose();
        assertEquals(StatusCode.MESSAGE_TOO_LARGE, phone.closeCode);
    }

    @Test
    void rateLimited() throws Exception {
        Peer phone = signedIn("uid-a");
        for (int i = 0; i < MessageRate.BURST * 3; i++) phone.text(msg("devices"));
        phone.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, phone.closeCode);
    }

    // ---- devices

    @Test
    void registerDeviceAndListDevices() throws Exception {
        Phone phone = device("uid-a", "Pixel 8");
        List<Store.DeviceRow> rows = store.devicesOf("uid-a");
        assertEquals(1, rows.size());
        assertEquals(phone.id, rows.getFirst().deviceId());
        assertArrayEquals(phone.pub, rows.getFirst().publicKey());

        phone.peer.text(msg("devices"));
        JsonNode list = node(phone.peer.nextText());
        assertEquals("devices", list.get("type").asText());
        assertEquals(phone.id, list.get("list").get(0).get("deviceId").asText());
        assertEquals("Pixel 8", list.get("list").get(0).get("name").asText());
    }

    @Test
    void registerWithoutProofOfTheKeyStoresNothing() throws Exception {
        Keys keys = keys();
        Keys other = keys();
        Peer phone = signedIn("uid-a");
        phone.text(msg("register-device", "publicKey", b64(keys.pub), "name", "Pixel"));
        Challenge challenge = challenge(phone);
        phone.text(msg("device-proof", "deviceId", "", "mac",
                b64(DeviceProof.deviceMac(other.priv, other.pub, challenge.ePub, challenge.nonce, ""))));
        phone.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, phone.closeCode);
        assertTrue(store.devicesOf("uid-a").isEmpty(), "no row before the proof passes");
    }

    @Test
    void wrongKeyRefused() throws Exception {
        Phone real = device("uid-a", "real");
        Keys attacker = keys();
        Peer socket = signedIn("uid-a");
        socket.text(msg("hello-device", "deviceId", real.id));
        Challenge challenge = challenge(socket);
        socket.text(msg("device-proof", "deviceId", real.id, "mac",
                b64(DeviceProof.deviceMac(attacker.priv, attacker.pub, challenge.ePub, challenge.nonce, real.id))));
        socket.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, socket.closeCode);
    }

    @Test
    void replayedProofRefused() throws Exception {
        Phone phone = device("uid-a", "phone");
        Peer first = signedIn("uid-a");
        first.text(msg("hello-device", "deviceId", phone.id));
        Challenge seen = challenge(first);
        String proof = msg("device-proof", "deviceId", phone.id, "mac",
                b64(DeviceProof.deviceMac(phone.priv, phone.pub, seen.ePub, seen.nonce, phone.id)));
        first.text(proof);
        first.text(msg("pcs"));
        assertEquals("pcs", type(first.nextText()), "proved");

        Peer second = signedIn("uid-a");
        second.text(msg("hello-device", "deviceId", phone.id));
        challenge(second);
        second.text(proof);                                  // the first challenge's proof, sent again
        second.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, second.closeCode);

        first.text(proof);                                   // single use: the challenge is spent
        first.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, first.closeCode);
    }

    @Test
    void challengeExpiresAfterThirtySeconds() throws Exception {
        Phone phone = device("uid-a", "phone");
        Peer socket = signedIn("uid-a");
        socket.text(msg("hello-device", "deviceId", phone.id));
        Challenge challenge = challenge(socket);
        clock.advance(Duration.ofSeconds(31));
        socket.text(msg("device-proof", "deviceId", phone.id, "mac",
                b64(DeviceProof.deviceMac(phone.priv, phone.pub, challenge.ePub, challenge.nonce, phone.id))));
        socket.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, socket.closeCode);
    }

    @Test
    void elevenDevicesAreTooMany() throws Exception {
        for (int i = 0; i < 10; i++) device("uid-a", "phone " + i);
        Keys keys = keys();
        Peer phone = signedIn("uid-a");
        phone.text(msg("register-device", "publicKey", b64(keys.pub), "name", "eleventh"));
        prove(phone, "", keys);
        JsonNode error = node(phone.nextText());
        assertEquals("error", error.get("type").asText());
        assertEquals("register-device", error.get("of").asText());
        assertEquals("too-many-devices", error.get("reason").asText());
        assertEquals(10, store.devicesOf("uid-a").size());
    }

    @Test
    void cannotRemoveAnotherAccountsDevice() throws Exception {
        Phone b = device("uid-b", "B phone");
        Phone a = device("uid-a", "A phone");

        a.peer.text(msg("remove-device", "deviceId", b.id));
        assertError(a.peer.nextText(), "remove-device");
        assertEquals(1, store.devicesOf("uid-b").size(), "B's device stays");
        b.peer.text(msg("devices"));
        assertEquals("devices", type(b.peer.nextText()), "B's socket stays open");

        a.peer.text(msg("hello-device", "deviceId", b.id));
        assertError(a.peer.nextText(), "hello-device");
    }

    @Test
    void removeDeviceClosesItsAccountSocket() throws Exception {
        Phone one = device("uid-a", "one");
        Phone two = device("uid-a", "two");
        one.peer.text(msg("remove-device", "deviceId", two.id));
        two.peer.awaitClose();
        JsonNode list = node(one.peer.nextText());
        assertEquals("devices", list.get("type").asText());
        assertEquals(1, list.get("list").size());
        assertEquals(one.id, list.get("list").get(0).get("deviceId").asText());
        assertEquals(List.of(one.id), store.devicesOf("uid-a").stream().map(Store.DeviceRow::deviceId).toList());
    }

    @Test
    void removeDeviceFromSocketWithoutDevice() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone kept = device("uid-a", "kept");
        Phone target = device("uid-a", "target");
        store.approve(pc.id, kept.id);
        store.approve(pc.id, target.id);
        Peer studio = signedIn("uid-a");                     // signed in, never a device (Studio on the PC)

        studio.text(msg("remove-device", "deviceId", target.id));
        JsonNode list = node(studio.nextText());
        assertEquals("devices", list.get("type").asText(), list.toString());
        assertEquals(1, list.get("list").size());
        assertEquals(kept.id, list.get("list").get(0).get("deviceId").asText());
        target.peer.awaitClose();
        assertTrue(store.rekeyDue(pc.id), "its PC must re-key");
        assertEquals("rekey-due", type(pc.control.nextText()));
        assertEquals(List.of(kept.id), store.devicesOf("uid-a").stream().map(Store.DeviceRow::deviceId).toList());

        // Another account's device is still refused.
        Phone theirs = device("uid-b", "theirs");
        studio.text(msg("remove-device", "deviceId", theirs.id));
        assertReason(studio.nextText(), "remove-device", "unknown-device");
        assertEquals(1, store.devicesOf("uid-b").size());
    }

    @Test
    void deleteAccountNeedsAFreshSignIn() throws Exception {
        Phone phone = device("uid-a", "one");
        clock.advance(Duration.ofMinutes(6));                // signed in 2 min before T0: now 8 min ago
        phone.peer.text(msg("delete-account"));
        JsonNode error = node(phone.peer.nextText());
        assertEquals("error", error.get("type").asText());
        assertEquals("delete-account", error.get("of").asText());
        assertEquals("sign-in-again", error.get("reason").asText());
        assertEquals(1, store.devicesOf("uid-a").size(), "nothing deleted");

        phone.peer.text(msg("token", "idToken", token("uid-a", clock.instant().plus(Duration.ofHours(1)),
                clock.instant().minusSeconds(30))));
        phone.peer.text(msg("delete-account"));
        phone.peer.awaitClose();
        assertTrue(store.devicesOf("uid-a").isEmpty());
    }

    @Test
    void deleteAccountClosesEverySocketOfTheAccount() throws Exception {
        Phone one = device("uid-a", "one");
        Phone two = device("uid-a", "two");
        Phone other = device("uid-b", "other");
        one.peer.text(msg("delete-account"));
        one.peer.awaitClose();
        two.peer.awaitClose();
        assertTrue(store.devicesOf("uid-a").isEmpty());
        other.peer.text(msg("devices"));
        assertEquals("devices", type(other.peer.nextText()));
    }

    // ---- PCs and joining

    @Test
    void otherAccountsPcIsInvisibleAndUnjoinable() throws Exception {
        Pc pcB = pc("uid-b", "B desk");
        Phone a = device("uid-a", "A phone");

        a.peer.text(msg("pcs"));
        assertEquals(0, node(a.peer.nextText()).get("list").size(), "B's PC is not listed");
        a.peer.text(msg("join", "pcId", pcB.id, "commit", b64(bytes(32))));
        assertError(a.peer.nextText(), "join");

        // B's own join is the first thing B's PC hears: A's never reached it.
        Phone b = device("uid-b", "B phone");
        b.peer.text(msg("pcs"));
        JsonNode list = node(b.peer.nextText());
        assertEquals(pcB.id, list.get("list").get(0).get("pcId").asText());
        assertEquals("B desk", list.get("list").get(0).get("name").asText());
        assertTrue(list.get("list").get(0).get("online").asBoolean());
        assertFalse(list.get("list").get(0).get("approved").asBoolean());
        b.peer.text(msg("join", "pcId", pcB.id, "commit", b64(bytes(32))));
        assertEquals("join-pending", type(b.peer.nextText()));
        JsonNode request = node(pcB.control.nextText());
        assertEquals("join-request", request.get("type").asText());
        assertEquals(b.id, request.get("deviceId").asText());
    }

    @Test
    void joinFansOutToPcAndApprovedDevices() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approved = device("uid-a", "approved");
        store.approve(pc.id, approved.id);
        Phone bystander = device("uid-a", "bystander");
        Phone other = device("uid-b", "other account");
        Phone joiner = device("uid-a", "joiner");
        byte[] joinerKey = store.devicesOf("uid-a").stream().filter(d -> d.deviceId().equals(joiner.id))
                .findFirst().orElseThrow().publicKey();

        joiner.peer.text(msg("join", "pcId", pc.id, "commit", b64(bytes(32))));
        JsonNode pending = node(joiner.peer.nextText());
        assertEquals("join-pending", pending.get("type").asText());
        assertEquals(pc.id, pending.get("pcId").asText());
        String requestId = pending.get("requestId").asText();

        for (Peer to : List.of(pc.control, approved.peer)) {
            JsonNode request = node(to.nextText());
            assertEquals("join-request", request.get("type").asText());
            assertEquals(requestId, request.get("requestId").asText());
            assertEquals(pc.id, request.get("pcId").asText());
            assertEquals(joiner.id, request.get("deviceId").asText());
            assertEquals("joiner", request.get("deviceName").asText());
            assertEquals(b64(joinerKey), request.get("publicKey").asText());
        }
        for (Phone quiet : List.of(bystander, other)) {
            quiet.peer.text(msg("devices"));
            assertEquals("devices", type(quiet.peer.nextText()), "nothing came before the sentinel");
        }
    }

    @Test
    void approvedJoinLogsEventsWithoutAccountCredentialsOrPairingData() throws Exception {
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        PrintStream original = System.out;
        String idToken = token("uid-a", clock.instant().plus(Duration.ofHours(1)));
        String sealed = b64(bytes(120));
        try (PrintStream output = new PrintStream(captured, true, StandardCharsets.UTF_8)) {
            System.setOut(output);
            Pc pc = pc("uid-a", "Desk");
            Phone approver = device("uid-a", "approver");
            store.approve(pc.id, approver.id);
            Phone joiner = device("uid-a", "joiner");
            joiner.peer.text(msg("token", "idToken", idToken));
            roundTrip(joiner.peer);
            String requestId = join(joiner, pc, approver);
            openAndReveal(approver.peer, requestId, joiner.peer);
            approver.peer.text(msg("approve", "requestId", requestId, "sealed", sealed));
            assertEquals(sealed, node(joiner.peer.nextText()).path("sealed").asText());
            roundTrip(approver.peer);

            String log = captured.toString(StandardCharsets.UTF_8);
            assertTrue(log.contains("join-approved"), "expected an approval event in the captured log");
            assertFalse(log.contains(idToken), "logged a Firebase ID token");
            assertFalse(log.contains(b64(approver.pub)) || log.contains(b64(joiner.pub)), "logged a device key");
            assertFalse(log.contains(sealed), "logged a sealed pairing");
        } finally {
            System.setOut(original);
        }
    }

    @Test
    void answerDeliversPairingToRequesterOnly() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone bystander = device("uid-a", "bystander");
        Phone joiner = device("uid-a", "joiner");

        String requestId = join(joiner, pc, approver);
        openAndReveal(approver.peer, requestId, joiner.peer);
        byte[] sealed = bytes(120);
        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(sealed)));
        JsonNode pairing = node(joiner.peer.nextText());
        assertEquals("pairing", pairing.get("type").asText());
        assertEquals(pc.id, pairing.get("pcId").asText());
        assertEquals(b64(sealed), pairing.get("sealed").asText());
        assertTrue(store.isApproved(pc.id, joiner.id));
        assertEquals(1, store.sealedFor("uid-a", joiner.id).size(), "kept until the phone acks it");
        assertEquals(b64(Store.stamp(sealed)), pairing.get("stamp").asText());
        String stamp = pairing.get("stamp").asText();
        bystander.peer.text(msg("pairing-ack", "pcId", pc.id, "stamp", stamp));   // another device's ack deletes nothing
        roundTrip(bystander.peer);
        assertEquals(1, store.sealedFor("uid-a", joiner.id).size());
        joiner.peer.text(msg("pairing-ack", "pcId", pc.id, "stamp", stamp));
        roundTrip(joiner.peer);
        assertTrue(store.sealedFor("uid-a", joiner.id).isEmpty(), "acked, so deleted");
        for (Phone quiet : List.of(bystander, approver)) {
            quiet.peer.text(msg("devices"));
            assertEquals("devices", type(quiet.peer.nextText()), "nothing came before the sentinel");
        }

        // A second answer to the same request is refused.
        approver.peer.text(msg("refuse", "requestId", requestId));
        assertError(approver.peer.nextText(), "refuse");

        // Refused: the requester hears it live.
        Phone second = device("uid-a", "second");
        String refusedId = join(second, pc, approver, joiner);
        open(approver.peer, refusedId, second.peer);         // refusing needs no reveal
        approver.peer.text(msg("refuse", "requestId", refusedId));
        JsonNode refused = node(second.peer.nextText());
        assertEquals("join-refused", refused.get("type").asText());
        assertEquals(pc.id, refused.get("pcId").asText());
        assertFalse(store.isApproved(pc.id, second.id));
    }

    @Test
    void cannotApproveAnotherAccountsRequest() throws Exception {
        Pc pcB = pc("uid-b", "B desk");
        Phone bApprover = device("uid-b", "B approver");
        store.approve(pcB.id, bApprover.id);
        Phone bJoiner = device("uid-b", "B joiner");
        String requestId = join(bJoiner, pcB, bApprover);

        Pc pcA = pc("uid-a", "A desk");
        Phone a = device("uid-a", "A phone");
        store.approve(pcA.id, a.id);
        a.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(a.peer.nextText(), "join-open", "unknown-request");
        a.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertError(a.peer.nextText(), "approve");
        a.peer.text(msg("refuse", "requestId", requestId));
        assertError(a.peer.nextText(), "refuse");
        assertFalse(store.isApproved(pcB.id, bJoiner.id));

        // A device of the account that is not approved for the PC cannot answer either.
        Phone bUnapproved = device("uid-b", "B unapproved");
        bUnapproved.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertError(bUnapproved.peer.nextText(), "approve");

        bUnapproved.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(bUnapproved.peer.nextText(), "join-open", "not-approved");

        // The request is still there for B's approved device.
        openAndReveal(bApprover.peer, requestId, bJoiner.peer);
        bApprover.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(bJoiner.peer.nextText()));
    }

    @Test
    void unprovedSocketCannotApprove() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approved = device("uid-a", "approved");
        store.approve(pc.id, approved.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approved);

        // A socket of the same account names the approved device but never proves its key.
        Peer posing = signedIn("uid-a");
        posing.text(msg("hello-device", "deviceId", approved.id));
        assertEquals("device-challenge", type(posing.nextText()));
        posing.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(posing.nextText(), "join-open", "no-device");
        posing.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertError(posing.nextText(), "approve");
        posing.text(msg("refuse", "requestId", requestId));
        assertError(posing.nextText(), "refuse");
        posing.text(msg("pairing-ack", "pcId", pc.id, "stamp", b64(bytes(16))));
        assertError(posing.nextText(), "pairing-ack");
        assertFalse(store.isApproved(pc.id, joiner.id));
        // remove-device needs no proved device (any signed-in socket of the account may remove one).

        openAndReveal(approved.peer, requestId, joiner.peer);
        approved.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()), "the request was left for the real device");
    }

    @Test
    void phoneApproveWhileRekeyDueRefused() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver);
        openAndReveal(approver.peer, requestId, joiner.peer);
        String gone = store.addDevice("uid-a", keys().pub, "gone").orElseThrow();
        store.approve(pc.id, gone);
        store.removeDevice("uid-a", gone);           // the PC must re-key: the approver's pairing is about to die

        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        JsonNode error = node(approver.peer.nextText());
        assertEquals("error", error.get("type").asText());
        assertEquals("approve", error.get("of").asText());
        assertEquals("rekey-due", error.get("reason").asText());
        approver.peer.text(msg("refuse", "requestId", requestId));
        assertEquals("rekey-due", node(approver.peer.nextText()).get("reason").asText());
        assertFalse(store.isApproved(pc.id, joiner.id));
        assertEquals(List.of(), store.sealedFor("uid-a", joiner.id), "nothing stored");
        assertTrue(store.joinOf("uid-a", requestId).isPresent(), "the request stays, to answer after the re-key");
    }

    @Test
    void selfApprovalRefused() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone phone = device("uid-a", "phone");
        store.approve(pc.id, phone.id);
        String requestId = join(phone, pc);
        phone.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        JsonNode error = node(phone.peer.nextText());
        assertEquals("error", error.get("type").asText());
        assertEquals("self", error.get("reason").asText());
        phone.peer.text(msg("refuse", "requestId", requestId));
        assertError(phone.peer.nextText(), "refuse");
    }

    @Test
    void helloDeviceDeliversWaitingSealedPairings() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Keys keys = keys();
        String deviceId = store.addDevice("uid-a", keys.pub, "Pixel").orElseThrow();
        store.approve(pc.id, deviceId);
        byte[] sealed = bytes(90);
        store.putSealed(pc.id, deviceId, sealed);

        Peer phone = hello("uid-a", deviceId, keys);
        JsonNode pairing = node(phone.nextText());
        assertEquals("pairing", pairing.get("type").asText());
        assertEquals(pc.id, pairing.get("pcId").asText());
        assertEquals(b64(sealed), pairing.get("sealed").asText());

        Peer again = hello("uid-a", deviceId, keys);
        assertEquals(b64(sealed), node(again.nextText()).get("sealed").asText(), "not acked: sent again");
        again.text(msg("pairing-ack", "pcId", pc.id, "stamp", pairing.get("stamp").asText()));
        roundTrip(again);

        Peer third = hello("uid-a", deviceId, keys);
        third.text(msg("pcs"));
        JsonNode pcs = node(third.nextText());
        assertEquals("pcs", pcs.get("type").asText(), "acked: gone");
        assertTrue(pcs.get("list").get(0).get("approved").asBoolean());
    }

    @Test
    void pairingGoesToTheNewestSocketOfTheDevice() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver);
        Peer newer = hello("uid-a", joiner.id, new Keys(joiner.priv, joiner.pub));
        roundTrip(newer);                   // its proof has run: it is the newest proved socket of the device

        openAndReveal(approver.peer, requestId, newer);     // the nonce, too, goes to the newest socket
        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(newer.nextText()));
        joiner.peer.text(msg("pcs"));
        assertEquals("pcs", type(joiner.peer.nextText()), "the older socket got nothing");
    }

    // ---- commit then reveal

    @Test
    void joinNeedsCommit() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone joiner = device("uid-a", "joiner");
        joiner.peer.text(msg("join", "pcId", pc.id));
        assertReason(joiner.peer.nextText(), "message", "invalid");
        joiner.peer.text(msg("join", "pcId", pc.id, "commit", b64(bytes(16))));
        assertReason(joiner.peer.nextText(), "message", "invalid");
        joiner.peer.text(msg("join", "pcId", pc.id, "commit", b64(bytes(33))));
        assertReason(joiner.peer.nextText(), "message", "invalid");
        // None of those stored a request: the PC's first message is the good join's.
        join(joiner, pc);
    }

    @Test
    void joinRequestCarriesCommit() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approved = device("uid-a", "approved");
        store.approve(pc.id, approved.id);
        Phone joiner = device("uid-a", "joiner");
        byte[] commit = bytes(32);

        joiner.peer.text(msg("join", "pcId", pc.id, "commit", b64(commit)));
        String requestId = node(joiner.peer.nextText()).get("requestId").asText();
        for (Peer to : List.of(pc.control, approved.peer)) {
            JsonNode request = node(to.nextText());
            assertEquals("join-request", request.get("type").asText());
            assertEquals(b64(joiner.pub), request.get("publicKey").asText());
            assertEquals(b64(commit), request.get("commit").asText());
        }
        Store.JoinRow row = store.joinOf("uid-a", requestId).orElseThrow();
        assertArrayEquals(commit, row.commit(), "the relay keeps the commit");
        assertNull(row.opener(), "nobody opened it yet");
    }

    @Test
    void firstOpenWinsSecondTaken() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone first = device("uid-a", "first");
        Phone second = device("uid-a", "second");
        store.approve(pc.id, first.id);
        store.approve(pc.id, second.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, first, second);

        open(first.peer, requestId, joiner.peer);
        second.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(second.peer.nextText(), "join-open", "taken");
        first.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(first.peer.nextText(), "join-open", "taken");
        pc.control.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(pc.control.nextText(), "join-open", "taken");
        assertEquals(first.id, store.joinOf("uid-a", requestId).orElseThrow().opener());
        quiet(joiner.peer);                                  // one nonce only reached the joiner
    }

    @Test
    void nonceGoesToJoinerOnly() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        Phone other = device("uid-a", "other approver");
        store.approve(pc.id, approver.id);
        store.approve(pc.id, other.id);
        Phone bystander = device("uid-a", "bystander");
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver, other);

        open(approver.peer, requestId, joiner.peer);
        for (Phone phone : List.of(approver, other, bystander)) quiet(phone.peer);
    }

    @Test
    void revealGoesToOpenerOnly() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        Phone other = device("uid-a", "other approver");
        store.approve(pc.id, approver.id);
        store.approve(pc.id, other.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver, other);

        openAndReveal(approver.peer, requestId, joiner.peer);
        for (Phone phone : List.of(other, joiner)) quiet(phone.peer);
        assertTrue(store.joinOf("uid-a", requestId).orElseThrow().revealed());

        // Only the joiner reveals its own request.
        Phone stranger = device("uid-a", "stranger");
        String second = join(stranger, pc, approver, other);
        open(approver.peer, second, stranger.peer);
        joiner.peer.text(msg("join-reveal", "requestId", second, "salt", b64(bytes(32))));
        assertReason(joiner.peer.nextText(), "join-reveal", "unknown-request");
        quiet(approver.peer);
    }

    @Test
    void revealBeforeNonceRefused() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver);

        joiner.peer.text(msg("join-reveal", "requestId", requestId, "salt", b64(bytes(32))));
        assertReason(joiner.peer.nextText(), "join-reveal", "bad-state");
        quiet(approver.peer);
        assertFalse(store.joinOf("uid-a", requestId).orElseThrow().revealed());

        openAndReveal(approver.peer, requestId, joiner.peer);     // the right order still works
    }

    @Test
    void revealTwiceRefused() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver);

        openAndReveal(approver.peer, requestId, joiner.peer);
        joiner.peer.text(msg("join-reveal", "requestId", requestId, "salt", b64(bytes(32))));
        assertReason(joiner.peer.nextText(), "join-reveal", "bad-state");
        quiet(approver.peer);                                // the second salt never reached the opener
    }

    @Test
    void onlyOpenerMayAnswer() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone opener = device("uid-a", "opener");
        Phone other = device("uid-a", "other");
        store.approve(pc.id, opener.id);
        store.approve(pc.id, other.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, opener, other);

        // Nobody opened it: nobody may answer.
        opener.peer.text(msg("refuse", "requestId", requestId));
        assertReason(opener.peer.nextText(), "refuse", "not-opener");

        openAndReveal(opener.peer, requestId, joiner.peer);
        other.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertReason(other.peer.nextText(), "approve", "not-opener");
        other.peer.text(msg("refuse", "requestId", requestId));
        assertReason(other.peer.nextText(), "refuse", "not-opener");
        pc.control.text(msg("refuse", "requestId", requestId));           // the PC did not open it either
        Peer otherSocket = hello("uid-a", opener.id, new Keys(opener.priv, opener.pub));
        otherSocket.text(msg("refuse", "requestId", requestId));           // the opener's device, another socket
        assertReason(otherSocket.nextText(), "refuse", "not-opener");
        assertTrue(store.joinOf("uid-a", requestId).isPresent(), "still waiting for its opener");

        opener.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()));
        assertTrue(store.isApproved(pc.id, joiner.id));
    }

    @Test
    void approveBeforeRevealRefused() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        store.approve(pc.id, approver.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver);

        open(approver.peer, requestId, joiner.peer);
        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertReason(approver.peer.nextText(), "approve", "bad-state");
        assertFalse(store.isApproved(pc.id, joiner.id));
        quiet(joiner.peer);

        reveal(joiner.peer, requestId, approver.peer);
        approver.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()));
    }

    @Test
    void openerGoneDropsRequestAndTellsJoiner() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone approver = device("uid-a", "approver");
        Phone other = device("uid-a", "other");
        store.approve(pc.id, approver.id);
        store.approve(pc.id, other.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, approver, other);

        open(approver.peer, requestId, joiner.peer);
        approver.peer.session.close();
        approver.peer.awaitClose();
        JsonNode refused = node(joiner.peer.nextText());
        assertEquals("join-refused", refused.get("type").asText(), refused.toString());
        assertEquals(pc.id, refused.get("pcId").asText());
        assertTrue(store.joinOf("uid-a", requestId).isEmpty(), "the request went");
        other.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        assertReason(other.peer.nextText(), "join-open", "unknown-request");

        // The joiner may ask again, with a new commit.
        String again = join(joiner, pc, other);
        assertFalse(again.equals(requestId), "a new request");
        openAndReveal(other.peer, again, joiner.peer);
        other.peer.text(msg("approve", "requestId", again, "sealed", b64(bytes(40))));
        assertEquals("pairing", type(joiner.peer.nextText()));
    }

    @Test
    void joinOpenErrorCarriesRequestId() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone first = device("uid-a", "first");
        Phone second = device("uid-a", "second");
        store.approve(pc.id, first.id);
        store.approve(pc.id, second.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, first, second);
        open(first.peer, requestId, joiner.peer);

        second.peer.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        JsonNode phoneError = node(second.peer.nextText());
        assertReason(phoneError.toString(), "join-open", "taken");
        assertEquals(requestId, phoneError.get("requestId").asText());
        pc.control.text(msg("join-open", "requestId", requestId, "nonce", b64(bytes(32))));
        JsonNode pcError = node(pc.control.nextText());
        assertReason(pcError.toString(), "join-open", "taken");
        assertEquals(requestId, pcError.get("requestId").asText());

        // An unknown request is echoed as received.
        String unknown = Ids.joinId();
        second.peer.text(msg("join-open", "requestId", unknown, "nonce", b64(bytes(32))));
        JsonNode unknownError = node(second.peer.nextText());
        assertReason(unknownError.toString(), "join-open", "unknown-request");
        assertEquals(unknown, unknownError.get("requestId").asText());
        joiner.peer.text(msg("join-reveal", "requestId", unknown, "salt", b64(bytes(32))));
        assertEquals(unknown, node(joiner.peer.nextText()).get("requestId").asText());

        // An error not tied to a request names none.
        second.peer.text(msg("join", "pcId", pc.id));
        assertNull(node(second.peer.nextText()).get("requestId"));
    }

    @Test
    void approveErrorCarriesRequestId() throws Exception {
        Pc pc = pc("uid-a", "Desk");
        Phone opener = device("uid-a", "opener");
        Phone other = device("uid-a", "other");
        store.approve(pc.id, opener.id);
        store.approve(pc.id, other.id);
        Phone joiner = device("uid-a", "joiner");
        String requestId = join(joiner, pc, opener, other);
        openAndReveal(opener.peer, requestId, joiner.peer);

        other.peer.text(msg("approve", "requestId", requestId, "sealed", b64(bytes(40))));
        JsonNode approve = node(other.peer.nextText());
        assertReason(approve.toString(), "approve", "not-opener");
        assertEquals(requestId, approve.get("requestId").asText());
        other.peer.text(msg("refuse", "requestId", requestId));
        JsonNode refuse = node(other.peer.nextText());
        assertReason(refuse.toString(), "refuse", "not-opener");
        assertEquals(requestId, refuse.get("requestId").asText());
    }

    // ---- helpers

    private record Phone(Peer peer, String id, byte[] priv, byte[] pub) {
    }

    private record Pc(Peer control, String id) {
    }

    private record Keys(byte[] priv, byte[] pub) {
    }

    private record Challenge(byte[] ePub, byte[] nonce) {
    }

    /** Waits until everything the socket sent before has been handled: its messages run in order. */
    private void roundTrip(Peer peer) throws Exception {
        peer.text(msg("devices"));
        assertEquals("devices", type(peer.nextText()));
    }

    private Keys keys() {
        byte[] priv = bytes(32);
        return new Keys(priv, DeviceProof.publicKey(priv));
    }

    /** Reads the relay's device-challenge. */
    private Challenge challenge(Peer peer) throws Exception {
        JsonNode node = node(peer.nextText());
        assertEquals("device-challenge", node.get("type").asText(), node.toString());
        return new Challenge(Base64.getUrlDecoder().decode(node.get("ePub").asText()),
                Base64.getUrlDecoder().decode(node.get("nonce").asText()));
    }

    /** Answers the relay's challenge for {@code deviceId} ("" when registering) with the device's key. */
    private void prove(Peer peer, String deviceId, Keys keys) throws Exception {
        Challenge c = challenge(peer);
        peer.text(msg("device-proof", "deviceId", deviceId, "mac",
                b64(DeviceProof.deviceMac(keys.priv, keys.pub, c.ePub, c.nonce, deviceId))));
    }

    /** A new signed-in socket that says hello as {@code deviceId} and proves its key. */
    private Peer hello(String uid, String deviceId, Keys keys) throws Exception {
        Peer peer = signedIn(uid);
        peer.text(msg("hello-device", "deviceId", deviceId));
        prove(peer, deviceId, keys);
        return peer;
    }

    /** A signed-in phone with a new device registered, its key proved. */
    private Phone device(String uid, String name) throws Exception {
        Keys keys = keys();
        Peer peer = signedIn(uid);
        peer.text(msg("register-device", "publicKey", b64(keys.pub), "name", name));
        prove(peer, "", keys);
        JsonNode device = node(peer.nextText());
        assertEquals("device", device.get("type").asText(), device.toString());
        return new Phone(peer, device.get("deviceId").asText(), keys.priv, keys.pub);
    }

    /** A registered PC owned by {@code uid}, its control socket open. */
    private Pc pc(String uid, String name) throws Exception {
        String pcId = Ids.pcId();
        String secret = Ids.secret();
        store.addPc(pcId, Ids.hash(secret));
        assertTrue(store.claimPc(pcId, uid, name));
        Peer control = new Peer();
        ClientUpgradeRequest request = new ClientUpgradeRequest(uri("/relay/pc"));
        request.setHeader("Authorization", "Bearer " + secret);
        request.setHeader("X-Pc-Id", pcId);
        client.connect(control, request).get(5, TimeUnit.SECONDS);
        return new Pc(control, pcId);
    }

    /**
     * {@code joiner} asks to join with a fresh commit; the PC and every listed approved phone hear it, commit and all.
     * Answers the request id.
     */
    private String join(Phone joiner, Pc pc, Phone... approved) throws Exception {
        String commit = b64(bytes(32));
        joiner.peer.text(msg("join", "pcId", pc.id, "commit", commit));
        JsonNode pending = node(joiner.peer.nextText());
        assertEquals("join-pending", pending.get("type").asText(), pending.toString());
        String requestId = pending.get("requestId").asText();
        JsonNode toPc = node(pc.control.nextText());
        assertEquals(requestId, toPc.get("requestId").asText());
        assertEquals(commit, toPc.get("commit").asText());
        for (Phone phone : approved) {
            JsonNode request = node(phone.peer.nextText());
            assertEquals(requestId, request.get("requestId").asText());
            assertEquals(commit, request.get("commit").asText());
        }
        return requestId;
    }

    /** {@code opener} opens the request with a fresh nonce; the joiner's socket hears it. Answers the nonce. */
    private String open(Peer opener, String requestId, Peer joiner) throws Exception {
        String nonce = b64(bytes(32));
        opener.text(msg("join-open", "requestId", requestId, "nonce", nonce));
        JsonNode got = node(joiner.nextText());
        assertEquals("join-nonce", got.get("type").asText(), got.toString());
        assertEquals(requestId, got.get("requestId").asText());
        assertEquals(nonce, got.get("nonce").asText());
        return nonce;
    }

    /** The joiner reveals its salt; the opener hears it. Answers the salt. */
    private String reveal(Peer joiner, String requestId, Peer opener) throws Exception {
        String salt = b64(bytes(32));
        joiner.text(msg("join-reveal", "requestId", requestId, "salt", salt));
        JsonNode got = node(opener.nextText());
        assertEquals("join-reveal", got.get("type").asText(), got.toString());
        assertEquals(requestId, got.get("requestId").asText());
        assertEquals(salt, got.get("salt").asText());
        return salt;
    }

    private void openAndReveal(Peer opener, String requestId, Peer joiner) throws Exception {
        open(opener, requestId, joiner);
        reveal(joiner, requestId, opener);
    }

    private void assertReason(String text, String of, String reason) throws Exception {
        JsonNode node = node(text);
        assertEquals("error", node.get("type").asText(), text);
        assertEquals(of, node.get("of").asText(), text);
        assertEquals(reason, node.get("reason").asText(), text);
    }

    /** Nothing came to the socket before this sentinel's answer. */
    private void quiet(Peer peer) throws Exception {
        peer.text(msg("devices"));
        assertEquals("devices", type(peer.nextText()), "nothing came before the sentinel");
    }

    private Peer signedIn(String uid) throws Exception {
        Peer peer = account();
        peer.text(msg("auth", "idToken", token(uid, clock.instant().plus(Duration.ofHours(1)))));
        roundTrip(peer);
        return peer;
    }

    private Peer account() throws Exception {
        Peer peer = new Peer();
        client.connect(peer, new ClientUpgradeRequest(uri("/relay/account"))).get(5, TimeUnit.SECONDS);
        return peer;
    }

    private Peer accountFrom(String origin) throws Exception {
        Peer peer = new Peer();
        ClientUpgradeRequest request = new ClientUpgradeRequest(uri("/relay/account"));
        request.setHeader("Origin", origin);
        client.connect(peer, request).get(5, TimeUnit.SECONDS);
        return peer;
    }

    private String token(String uid, Instant expires) throws JOSEException {
        return token(uid, expires, clock.instant().minusSeconds(120));
    }

    private String token(String uid, Instant expires, Instant authTime) throws JOSEException {
        Instant now = clock.instant();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("https://securetoken.google.com/" + PROJECT)
                .audience(PROJECT)
                .subject(uid)
                .issueTime(Date.from(now.minusSeconds(60)))
                .expirationTime(Date.from(expires))
                .claim("auth_time", authTime.getEpochSecond())
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("kid-1").build(), claims);
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }

    private void assertError(String text, String of) throws Exception {
        JsonNode node = node(text);
        assertEquals("error", node.get("type").asText(), text);
        assertEquals(of, node.get("of").asText(), text);
        assertNull(node.get("list"));
    }

    private String msg(String type, String... fields) {
        var out = json.createObjectNode();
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
