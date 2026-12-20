// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.MemoryStore;
import com.botmaker.relay.store.Store;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.eclipse.jetty.websocket.api.exceptions.UpgradeException;
import org.eclipse.jetty.websocket.client.ClientUpgradeRequest;
import org.eclipse.jetty.websocket.client.WebSocketClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/** The relay's sockets end to end: a fake PC and fake phones talk to a real relay through Jetty's client. */
class PairingsTest {

    private static final Instant T0 = Instant.parse("2026-12-20T10:00:00Z");
    private static final int MIB = 1024 * 1024;
    private static final String OFFLINE = "{\"type\":\"offline\",\"v\":1}";
    private static final String BUSY = "{\"type\":\"busy\",\"v\":1}";
    private static final String REPLACED = "{\"type\":\"replaced\",\"v\":1}";
    private static final String PAIRED = "{\"type\":\"paired\",\"v\":1}";
    private static final String HELLO = "{\"type\":\"hello\",\"v\":1,\"salt\":\"AAECAwQFBgcICQoLDA0ODw\"}";
    private static final Pairings.Timing TEST_TIMING =
            new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1));

    private final ObjectMapper json = new ObjectMapper();
    private final Random random = new Random(7);
    private final RecordingPush push = new RecordingPush();
    private MutableClock clock;
    private Store store;
    private RelayServer server;
    private WebSocketClient client;
    private String pcId;
    private String secret;

    @BeforeEach
    void start() throws Exception {
        clock = new MutableClock(T0);
        client = new WebSocketClient();
        client.setMaxBinaryMessageSize(8L * MIB);
        client.setMaxTextMessageSize(8L * MIB);
        client.setIdleTimeout(Duration.ofMinutes(5));
        client.start();
        startRelay(new MemoryStore(clock), TEST_TIMING);
        pcId = Ids.pcId();
        secret = Ids.secret();
        store.addPc(pcId, Ids.hash(secret));
    }

    private void startRelay(Store using, Pairings.Timing timing) throws Exception {
        startRelay(using, timing, Pairings.Caps.of(150));
    }

    private void startRelay(Store using, Pairings.Timing timing, Pairings.Caps caps) throws Exception {
        if (server != null) server.close();
        store = using;
        server = new RelayServer(new RelayConfig(0, "u", "u", Path.of("/p"), null, 150, "127.0.0.1"), store, clock,
                timing, caps, push, Runnable::run);
        server.start();
    }

    @AfterEach
    void stop() throws Exception {
        client.stop();
        server.close();
    }

    @Test
    void phoneReachesPc() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        assertTrue(connId.matches("[a-z2-7]{26}"), connId);

        // Sent before the PC's data socket exists: held, then delivered in order.
        byte[] early = bytes(1000);
        phone.text(HELLO);
        phone.binary(early);
        Peer data = data(pcId, secret, connId);
        assertEquals(HELLO, data.nextText(), "hello crosses the pair");
        assertArrayEquals(early, data.nextBinary());

        byte[] toPhone = bytes(5000);
        data.text(HELLO);
        data.binary(toPhone);
        assertEquals(HELLO, phone.nextText());
        assertArrayEquals(toPhone, phone.nextBinary());

        // Every other text is the relay's: consumed, never forwarded. The binary after it arrives first.
        byte[] toPc = bytes(256);
        phone.text("{\"type\":\"wake\",\"v\":1}");
        phone.text("not json at all");
        phone.binary(toPc);
        assertArrayEquals(toPc, data.nextBinary());
        byte[] back = bytes(17);
        data.text("{\"type\":\"register-push\",\"v\":1,\"token\":\"t\"}");
        data.binary(back);
        assertArrayEquals(back, phone.nextBinary());
        // Sentinel: the next thing on the control socket is the next phone's incoming, nothing from this pair.
        phone(pcId, null);
        incoming(control);
    }

    @Test
    void secondHelloClosesItsEnd() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));
        phone.text(HELLO);
        assertEquals(HELLO, data.nextText(), "one hello crosses");
        phone.text(HELLO);
        phone.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, phone.closeCode);
        data.awaitClose();

        // The same before the data socket opens, and from the PC's end.
        Peer early = phone(pcId, null);
        incoming(control);
        early.text(HELLO);
        early.text(HELLO);
        early.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, early.closeCode);

        Peer third = phone(pcId, null);
        Peer thirdData = data(pcId, secret, incoming(control));
        thirdData.text(HELLO);
        assertEquals(HELLO, third.nextText());
        thirdData.text(HELLO);
        thirdData.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, thirdData.closeCode);
        third.awaitClose();
    }

    @Test
    void phoneCannotForgeControlMessages() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        Peer data = data(pcId, secret, connId);
        phone.text(new RelayMessage.Paired(connId).json());
        phone.text(new RelayMessage.Incoming(connId).json());
        phone.text(new RelayMessage.Refused(connId).json());

        byte[] sentinel = bytes(32);
        phone.binary(sentinel);
        assertArrayEquals(sentinel, data.nextBinary(), "the phone is still paired");
        assertEquals(1, phone.closed.getCount(), "the phone was closed");
        phone(pcId, null);
        incoming(control);                              // the control socket got nothing the phone sent
    }

    @Test
    void offlinePcAnswersOffline() throws Exception {
        Peer phone = phone(pcId, null);
        assertEquals(OFFLINE, phone.nextText());
        phone.awaitClose();
    }

    @Test
    void badSecretRejected() throws Exception {
        assertEquals(401, controlStatus(pcId, Ids.secret()), "wrong secret");
        assertEquals(401, controlStatus(Ids.pcId(), secret), "unknown pcId");
        assertEquals(401, upgradeStatus("/relay/pc", Map.of()), "no headers");
        assertEquals(401, upgradeStatus("/relay/pc", Map.of("Authorization", secret, "X-Pc-Id", pcId)),
                "no Bearer prefix");
    }

    @Test
    void fifthPhoneRefused() throws Exception {
        Peer control = control(pcId, secret);
        List<Peer> phones = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            phones.add(phone(pcId, null));
            incoming(control);
        }
        Peer fifth = phone(pcId, null);
        assertEquals(BUSY, fifth.nextText());
        fifth.awaitClose();

        // The client sees its close before the relay may have forgotten the phone: retry until a slot is free.
        phones.getFirst().session.close();
        phones.getFirst().awaitClose();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (true) {
            Peer next = phone(pcId, null);
            String message = control.got.poll(500, TimeUnit.MILLISECONDS) instanceof String text ? text : null;
            if (message != null) {
                assertEquals("incoming", json.readTree(message).get("type").asText());
                break;
            }
            assertEquals(BUSY, next.nextText());
            assertTrue(System.nanoTime() < deadline, "no slot came free");
        }
    }

    @Test
    void pcFasterThanCapIsSlowed() throws Exception {
        long cap = 250_000;
        startRelay(store, TEST_TIMING, new Pairings.Caps(cap, 150 * 125_000L));
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));

        // The PC pushes all of it at once: 61 frames of 16 KiB, about 1 MB.
        int frames = 61;
        int frameSize = 16 * 1024;
        byte[] frame = bytes(frameSize);
        for (int i = 0; i < frames; i++) data.binary(frame);

        long[] at = new long[frames];
        for (int i = 0; i < frames; i++) {
            assertArrayEquals(frame, phone.nextBinary());
            at[i] = System.nanoTime();
        }

        // Leave out the burst: measure from the first frame that arrives a second after the first one.
        int from = 0;
        while (at[from] - at[0] < TimeUnit.SECONDS.toNanos(1)) from++;
        double seconds = (at[frames - 1] - at[from]) / 1e9;
        assertTrue(seconds > 1, "measured over " + seconds + " s: too short to say");
        double rate = (frames - 1 - from) * (double) frameSize / seconds;
        assertTrue(rate > cap * 0.8 && rate < cap * 1.2, "the phone got " + (long) rate + " B/s, cap " + cap);

        // The cap is one way: the phone's frames are not held back.
        byte[] input = bytes(200_000);
        phone.binary(input);
        assertArrayEquals(input, data.nextBinary());
    }

    @Test
    void totalCapAnswersBusy() throws Exception {
        startRelay(store, TEST_TIMING, new Pairings.Caps(Pairings.Caps.SOCKET, 125_000));   // 1 Mbit/s in all
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));
        Peer other = phone(pcId, null);
        incoming(control);                               // another pair, not yet saturated: admitted

        byte[] saturating = bytes(300_000);               // over 90 % of two seconds of 125 kB/s
        data.binary(saturating);
        assertArrayEquals(saturating, phone.nextBinary());

        Peer late = phone(pcId, null);
        assertEquals(BUSY, late.nextText());
        late.awaitClose();

        // The pairs that were there are not cut, and the held-back PC frame still arrives.
        byte[] after = bytes(100);
        data.binary(after);
        assertArrayEquals(after, phone.nextBinary());
        assertEquals(1, phone.closed.getCount(), "the paired phone was closed");
        assertEquals(1, other.closed.getCount(), "the waiting phone was closed");
    }

    @Test
    void dataSocketTimeout() throws Exception {
        Peer control = control(pcId, secret);
        long started = System.nanoTime();
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        assertTrue(phone.closed.await(10, TimeUnit.SECONDS), "the phone was not closed");
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(waited >= 4_500, "closed after " + waited + " ms, before the 5 s wait");
        assertEquals(404, dataStatus(pcId, secret, connId), "the connId is gone");
    }

    @Test
    void secondControlSocketReplacesFirst() throws Exception {
        Peer first = control(pcId, secret);
        Peer second = control(pcId, secret);
        assertEquals(REPLACED, first.nextText());
        first.awaitClose();

        phone(pcId, null);
        incoming(second);
        assertNull(first.got.poll());
    }

    @Test
    void pcReconnectsAndPhoneReconnects() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));
        byte[] one = bytes(64);
        phone.binary(one);
        assertArrayEquals(one, data.nextBinary());

        control.session.close();
        control.awaitClose();
        phone.awaitClose();
        data.awaitClose();

        Peer again = control(pcId, secret);
        Peer phoneAgain = phone(pcId, null);
        Peer dataAgain = data(pcId, secret, incoming(again));
        byte[] two = bytes(64);
        dataAgain.binary(two);
        assertArrayEquals(two, phoneAgain.nextBinary());

        // Either end closing closes the other.
        phoneAgain.session.close();
        dataAgain.awaitClose();
    }

    @Test
    void idleSocketSurvivesPings() throws Exception {
        startRelay(store, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(1), Duration.ofHours(1)));
        String quietId = Ids.pcId();
        String quietSecret = Ids.secret();
        store.addPc(quietId, Ids.hash(quietSecret));

        Peer pinging = control(pcId, secret);
        Peer quiet = control(quietId, quietSecret);
        for (int i = 0; i < 12; i++) {                  // 3 s of pings, three idle timeouts' worth
            pinging.session.sendPing(ByteBuffer.wrap(new byte[]{(byte) i}), Callback.NOOP);
            Thread.sleep(250);
        }
        quiet.awaitClose();                             // the idle timeout is real: a quiet socket goes
        assertEquals(1, pinging.closed.getCount(), "the pinging socket was closed");
        assertTrue(pinging.session.isOpen());
        assertTrue(pinging.pongs.get() > 0, "the relay answered no ping");
    }

    @Test
    void largeFramePasses() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));

        byte[] up = bytes(4 * MIB);
        phone.binary(up);
        assertArrayEquals(up, data.nextBinary());
        byte[] down = bytes(4 * MIB);
        data.binary(down);
        assertArrayEquals(down, phone.nextBinary());

        phone.binary(bytes(4 * MIB + 1));
        phone.awaitClose();
        assertEquals(StatusCode.MESSAGE_TOO_LARGE, phone.closeCode);
        data.awaitClose();
    }

    @Test
    void earlyFramesPastOneMibClosePhone() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        incoming(control);
        phone.binary(bytes(MIB));
        phone.binary(bytes(1));
        phone.awaitClose();
        assertEquals(StatusCode.MESSAGE_TOO_LARGE, phone.closeCode);
    }

    @Test
    void refusedCountsAgainstIp() throws Exception {
        Peer control = control(pcId, secret);
        String ip = "203.0.113.7";
        for (int i = 0; i < 5; i++) {
            Peer phone = phone(pcId, ip);
            control.text(new RelayMessage.Refused(incoming(control)).json());
            phone.awaitClose();
        }
        assertEquals(429, phoneStatus(pcId, ip));
        phone(pcId, "198.51.100.1");
        incoming(control);

        clock.advance(Duration.ofMinutes(9));
        assertEquals(429, phoneStatus(pcId, ip), "still inside the 10 minutes");
        clock.advance(Duration.ofMinutes(1));
        phone(pcId, ip);
        incoming(control);
    }

    @Test
    void refusalsBlockOnlyTheRefusingPc() throws Exception {
        String otherId = Ids.pcId();
        String otherSecret = Ids.secret();
        store.addPc(otherId, Ids.hash(otherSecret));
        Peer hostile = control(pcId, secret);
        Peer other = control(otherId, otherSecret);
        String ip = "203.0.113.9";
        for (int i = 0; i < 5; i++) {
            Peer phone = phone(pcId, ip);
            hostile.text(new RelayMessage.Refused(incoming(hostile)).json());
            phone.awaitClose();
        }
        assertEquals(429, phoneStatus(pcId, ip), "blocked from the refusing PC");
        phone(otherId, ip);
        incoming(other);                                // a shared address still reaches every other PC
    }

    @Test
    void expiredRefusalsAreForgotten() throws Exception {
        Peer control = control(pcId, secret);
        for (int i = 0; i < 3; i++) {
            Peer phone = phone(pcId, "192.0.2." + i);
            control.text(new RelayMessage.Refused(incoming(control)).json());
            phone.awaitClose();
        }
        assertEquals(3, server.pairings().strikeCount());
        clock.advance(Duration.ofMinutes(11));
        Peer phone = phone(pcId, "192.0.2.9");
        control.text(new RelayMessage.Refused(incoming(control)).json());
        phone.awaitClose();
        assertEquals(1, server.pairings().strikeCount(), "a refusal after a full block drops the expired entries");
    }

    @Test
    void pairedRelayedToPhone() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        control.text(new RelayMessage.Paired(Ids.pcId()).json());     // not this phone's: ignored
        control.text(new RelayMessage.Paired(connId).json());
        assertEquals(PAIRED, phone.nextText());
        Peer data = data(pcId, secret, connId);
        byte[] sentinel = bytes(32);
        data.binary(sentinel);
        assertArrayEquals(sentinel, phone.nextBinary(), "one paired only");
    }

    @Test
    void phoneSocketsLimitedPerIp() throws Exception {
        String ip = "2001:db8:5:6::1";
        for (int i = 0; i < 30; i++) {
            phone(pcId, ip).awaitClose();               // offline: answered and closed
        }
        assertEquals(429, phoneStatus(pcId, "2001:db8:5:6::ffff"), "the same /64");
        phone(pcId, "2001:db8:5:7::1").awaitClose();
        clock.advance(Duration.ofMinutes(1));
        phone(pcId, ip).awaitClose();
    }

    @Test
    void dataSocketNeedsItsOwnConnId() throws Exception {
        Peer control = control(pcId, secret);
        phone(pcId, null);
        String connId = incoming(control);
        String otherId = Ids.pcId();
        String otherSecret = Ids.secret();
        store.addPc(otherId, Ids.hash(otherSecret));

        assertEquals(401, dataStatus(pcId, Ids.secret(), connId), "wrong secret");
        assertEquals(404, dataStatus(otherId, otherSecret, connId), "another PC's connId");
        assertEquals(404, dataStatus(pcId, secret, Ids.pcId()), "unknown connId");
        data(pcId, secret, connId);
        assertEquals(404, dataStatus(pcId, secret, connId), "already served");
    }

    @Test
    void controlSocketMarksThePcSeen() throws Exception {
        CountDownLatch seen = new CountDownLatch(3);
        MemoryStore memory = new MemoryStore(clock);
        Store counting = (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("seen") && pcId.equals(args[0])) seen.countDown();
                    return method.invoke(memory, args);
                });
        startRelay(counting, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120),
                Duration.ofMillis(100)));
        store.addPc(pcId, Ids.hash(secret));

        control(pcId, secret);
        assertTrue(seen.await(5, TimeUnit.SECONDS), "seen on connect, then on each tick");
    }

    @Test
    void registerOnlyAfterPaired() throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);

        phone.text(registerPush("tok-early"));
        phone.text(HELLO);
        Peer data = data(pcId, secret, connId);
        // The hello was sent after the register-push, on the same socket: once it crosses, the register-push is dealt with.
        assertEquals(HELLO, data.nextText());
        assertEquals(List.of(), store.pushTargets(pcId), "before paired: ignored");

        control.text(new RelayMessage.Paired(connId).json());
        assertEquals(PAIRED, phone.nextText());
        phone.text(registerPush("tok-late"));
        byte[] sentinel = bytes(16);
        phone.binary(sentinel);
        assertArrayEquals(sentinel, data.nextBinary());
        server.pairings().flushStore();
        assertEquals(List.of("tok-late"), store.pushTargets(pcId), "after paired: stored");
        assertEquals(0, data.got.size(), "handled by the relay, never forwarded to the PC");
    }

    @Test
    void registerPushIsValidated() throws Exception {
        Pair paired = pairedPhone();
        paired.phone.text(registerPush("   "));
        paired.phone.text(registerPush("x".repeat(4097)));
        paired.phone.text(registerPush("y".repeat(4096)));
        for (int i = 0; i < 12; i++) paired.phone.text(registerPush("tok-" + i));
        paired.phone.text(registerPush("tok-0"));
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        server.pairings().flushStore();

        List<String> targets = store.pushTargets(pcId);
        assertEquals(10, targets.size(), "at most 10 per PC: " + targets);
        assertTrue(targets.contains("y".repeat(4096)), "4096 characters is allowed");
        assertTrue(targets.contains("tok-0") && targets.contains("tok-7"), "the first ones are kept: " + targets);
        assertTrue(!targets.contains("tok-9") && !targets.contains("tok-11"), "past the cap: ignored");
        assertTrue(!targets.contains("   ") && !targets.contains("x".repeat(4097)));
    }

    @Test
    void wakeOnTheControlSocketPushesOncePerMinute() throws Exception {
        store.addPushTarget(pcId, "tok-a");
        Peer control = control(pcId, secret);
        control.text(WAKE);
        assertEquals("tok-a", push.next());
        control.text(WAKE);                                  // within the minute: dropped
        clock.advance(Duration.ofSeconds(60));
        store.removePushTarget("tok-a");
        store.addPushTarget(pcId, "tok-b");
        control.text(WAKE);
        assertEquals("tok-b", push.next(), "a second wake in the first minute would have sent tok-a again");
        assertEquals(0, push.pending());
    }

    @Test
    void forgetPushClearsTargets() throws Exception {
        String other = Ids.pcId();
        store.addPc(other, Ids.hash(Ids.secret()));
        store.addPushTarget(pcId, "tok-a");
        store.addPushTarget(pcId, "tok-b");
        store.addPushTarget(other, "tok-a");
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        control.text(FORGET_PUSH);
        // Sentinel: the control socket handles its messages in order, so once paired is answered, forget-push was done.
        control.text(new RelayMessage.Paired(connId).json());
        assertEquals(PAIRED, phone.nextText());
        server.pairings().flushStore();
        assertEquals(List.of(), store.pushTargets(pcId));
        assertEquals(List.of("tok-a"), store.pushTargets(other), "another PC's registrations stay");
    }

    @Test
    void forgetPushIsCoalesced() throws Exception {
        startRelay(store, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1),
                Duration.ofSeconds(20), Duration.ofSeconds(1)));
        Peer control = control(pcId, secret);
        store.addPushTarget(pcId, "tok-a");
        control.text(FORGET_PUSH);
        awaitTrue(() -> store.pushTargets(pcId).isEmpty(), "the first forget-push runs at once");

        store.addPushTarget(pcId, "tok-b");
        long sent = System.nanoTime();
        for (int i = 0; i < 5; i++) control.text(FORGET_PUSH);   // inside the interval: one, at its end
        Thread.sleep(300);
        server.pairings().flushStore();
        assertEquals(List.of("tok-b"), store.pushTargets(pcId), "held until the interval ends");
        awaitTrue(() -> store.pushTargets(pcId).isEmpty(), "the held forget-push ran");
        assertTrue(System.nanoTime() - sent >= TimeUnit.MILLISECONDS.toNanos(500), "not before the interval");
        assertEquals(1, control.closed.getCount(), "a few forget-push are no flood");
    }

    @Test
    void repeatedForgetsOfOnePcQueueOneTaskEvenAcrossReconnects() throws Exception {
        MemoryStore memory = new MemoryStore(clock);
        java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicInteger forgets = new java.util.concurrent.atomic.AtomicInteger();
        Store slow = (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> {
                    CountDownLatch held = gate.get();
                    if (held != null && method.getName().equals("pushTargets")) held.await(10, TimeUnit.SECONDS);
                    if (method.getName().equals("removePushTargets")) forgets.incrementAndGet();
                    return method.invoke(memory, args);
                });
        startRelay(slow, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1),
                Duration.ofSeconds(20), Duration.ofSeconds(1)));
        store.addPc(pcId, Ids.hash(secret));
        Pair paired = pairedPhone();

        CountDownLatch stuck = new CountDownLatch(1);
        gate.set(stuck);
        paired.phone.text(registerPush("hold-the-store-thread"));
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        for (int i = 0; i < 5; i++) paired.control.text(FORGET_PUSH);
        Thread.sleep(200);
        Peer again = control(pcId, secret);             // a reconnect does not reset the PC's interval
        for (int i = 0; i < 5; i++) again.text(FORGET_PUSH);
        Thread.sleep(200);
        assertEquals(1, server.pairings().owedRevocations(), "one forget waits for the store thread, not ten");

        gate.set(null);
        stuck.countDown();
        server.pairings().flushStore();
        assertEquals(1, forgets.get(), "the first forget ran once");
        awaitTrue(() -> forgets.get() == 2, "the held forget runs at the interval's end, once");
        Thread.sleep(1_300);
        assertEquals(2, forgets.get(), "ten forget-push, two store calls");
    }

    @Test
    void queuedRegisterAndUnregisterOfOneTokenKeepTheirOrder() throws Exception {
        MemoryStore memory = new MemoryStore(clock);
        java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate = new java.util.concurrent.atomic.AtomicReference<>();
        Store slow = (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> {
                    CountDownLatch held = gate.get();
                    if (held != null && method.getName().equals("pushTargets")) held.await(10, TimeUnit.SECONDS);
                    return method.invoke(memory, args);
                });
        startRelay(slow, TEST_TIMING);
        store.addPc(pcId, Ids.hash(secret));
        Pair paired = pairedPhone();

        CountDownLatch stuck = new CountDownLatch(1);
        gate.set(stuck);
        paired.phone.text(registerPush("hold"));
        paired.phone.text(registerPush("gone"));        // register, then unregister: gone
        paired.phone.text(new RelayMessage.UnregisterPush("gone").json());
        paired.phone.text(new RelayMessage.UnregisterPush("back").json());
        paired.phone.text(registerPush("back"));        // unregister, then register: kept
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        gate.set(null);
        stuck.countDown();
        server.pairings().flushStore();
        server.pairings().flushStore();
        assertEquals(java.util.Set.of("hold", "back"), java.util.Set.copyOf(store.pushTargets(pcId)));
    }

    /** A store whose pushTargets waits while {@code gate} holds a latch. */
    private Store gated(java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate) {
        MemoryStore memory = new MemoryStore(clock);
        return (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> {
                    CountDownLatch held = gate.get();
                    if (held != null && method.getName().equals("pushTargets")) held.await(10, TimeUnit.SECONDS);
                    return method.invoke(memory, args);
                });
    }

    @Test
    void aPhoneRevokesTokensNeverAllEvenPastThePendingCap() throws Exception {
        var gate = new java.util.concurrent.atomic.AtomicReference<CountDownLatch>();
        startRelay(gated(gate), TEST_TIMING);
        store.addPc(pcId, Ids.hash(secret));
        store.addPushTarget(pcId, "other-phone");
        Pair paired = pairedPhone();
        paired.phone.text(registerPush("mine"));
        awaitTrue(() -> store.pushTargets(pcId).contains("mine"), "registered, and the PC's tokens known");
        server.pairings().flushStore();

        CountDownLatch stuck = new CountDownLatch(1);
        gate.set(stuck);
        paired.phone.text(new RelayMessage.UnregisterPush("garbage-0").json());   // its drain waits on the store
        Thread.sleep(100);
        for (int i = 1; i <= Pairings.MAX_PUSH_TARGETS + 4; i++) {
            paired.phone.text(new RelayMessage.UnregisterPush("garbage-" + i).json());
        }
        paired.phone.text(new RelayMessage.UnregisterPush("mine").json());       // past the cap: still kept
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        gate.set(null);
        stuck.countDown();
        server.pairings().flushStore();
        server.pairings().flushStore();
        assertEquals(List.of("other-phone"), store.pushTargets(pcId), "only the phone's own token went");
    }

    @Test
    void onePcFloodingItsPushChangesLeavesAnotherPcAlone() throws Exception {
        var gate = new java.util.concurrent.atomic.AtomicReference<CountDownLatch>();
        startRelay(gated(gate), TEST_TIMING);
        store.addPc(pcId, Ids.hash(secret));
        String otherPc = Ids.pcId();
        String otherSecret = Ids.secret();
        store.addPc(otherPc, Ids.hash(otherSecret));
        Pair flooding = pairedPhone();
        Pair quiet = pairedPhone(otherPc, otherSecret);

        CountDownLatch stuck = new CountDownLatch(1);
        gate.set(stuck);
        for (int i = 0; i < 9; i++) {
            flooding.phone.text(registerPush("flood-" + i));
            flooding.phone.text(new RelayMessage.UnregisterPush("flood-x-" + i).json());
        }
        flooding.phone.binary(bytes(8));
        flooding.data.nextBinary();
        flooding.control.text(FORGET_PUSH);
        quiet.phone.text(registerPush("quiet-token"));
        quiet.phone.binary(bytes(8));
        quiet.data.nextBinary();
        Thread.sleep(100);
        assertTrue(server.pairings().owedRevocations() <= 2, "one record per PC");
        gate.set(null);
        stuck.countDown();
        awaitTrue(() -> store.pushTargets(otherPc).equals(List.of("quiet-token")), "the other PC's register ran");
        server.pairings().flushStore();
        assertEquals(List.of(), store.pushTargets(pcId), "the forget-push came last for the flooding PC");
    }

    @Test
    void aFullStoreQueueStillRevokes() throws Exception {
        MemoryStore memory = new MemoryStore(clock);
        java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate = new java.util.concurrent.atomic.AtomicReference<>();
        Store slow = (Store) Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[]{Store.class},
                (proxy, method, args) -> {
                    CountDownLatch held = gate.get();
                    if (held != null && method.getName().equals("pushTargets")) held.await(10, TimeUnit.SECONDS);
                    return method.invoke(memory, args);
                });
        startRelay(slow, TEST_TIMING);
        store.addPc(pcId, Ids.hash(secret));
        store.addPushTarget(pcId, "revoked");
        Pair paired = pairedPhone();

        // The store thread is stuck on the first register; the PC's share of the queue then fills up.
        CountDownLatch first = new CountDownLatch(1);
        gate.set(first);
        for (int i = 0; i < Pairings.STORE_PER_PC + 3; i++) paired.phone.text(registerPush("tok-" + i));
        paired.phone.text(new RelayMessage.UnregisterPush("revoked").json());
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();                       // every text above was handled (queued or dropped)
        gate.set(null);
        first.countDown();
        server.pairings().flushStore();
        List<String> after = store.pushTargets(pcId);
        assertTrue(!after.contains("revoked"), "the unregister ran past a full queue: " + after);
        assertTrue(!after.contains("tok-" + (Pairings.STORE_PER_PC + 2)), "past the PC's share: dropped " + after);

        // The same for forget-push behind a full queue.
        Thread.sleep(2_100);                            // the phone's text rate refills
        CountDownLatch second = new CountDownLatch(1);
        gate.set(second);
        for (int i = 0; i < Pairings.STORE_PER_PC + 3; i++) paired.phone.text(registerPush("again-" + i));
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        paired.control.text(FORGET_PUSH);
        Thread.sleep(200);                              // the control socket's text is handled on its own thread
        gate.set(null);
        second.countDown();
        awaitTrue(() -> {
            try {
                server.pairings().flushStore();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
            return store.pushTargets(pcId).isEmpty();
        }, "the forget-push ran past a full queue");
    }

    @Test
    void phoneUnregistersItsTokenForThisPcOnly() throws Exception {
        String other = Ids.pcId();
        store.addPc(other, Ids.hash(Ids.secret()));
        store.addPushTarget(other, "tok-a");
        Pair paired = pairedPhone();
        paired.phone.text(registerPush("tok-a"));
        paired.phone.text(registerPush("tok-b"));
        paired.phone.text(new RelayMessage.UnregisterPush("tok-a").json());
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        server.pairings().flushStore();
        assertEquals(List.of("tok-b"), store.pushTargets(pcId));
        assertEquals(List.of("tok-a"), store.pushTargets(other), "another PC keeps the phone's registration");
        assertEquals(0, paired.data.got.size(), "not forwarded");
    }

    @Test
    void unpairedPhoneCannotUnregister() throws Exception {
        store.addPushTarget(pcId, "tok-a");
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));
        phone.text(new RelayMessage.UnregisterPush("tok-a").json());
        phone.text(HELLO);
        assertEquals(HELLO, data.nextText());
        server.pairings().flushStore();
        assertEquals(List.of("tok-a"), store.pushTargets(pcId));
    }

    @Test
    void phoneThePcNeverConfirmsIsClosedAndCounted() throws Exception {
        startRelay(store, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1),
                Duration.ofMillis(500), Duration.ofSeconds(10)));
        Peer control = control(pcId, secret);
        String ip = "203.0.113.20";
        for (int i = 0; i < Pairings.REFUSALS; i++) {
            Peer phone = phone(pcId, ip);
            Peer data = data(pcId, secret, incoming(control));
            phone.text(HELLO);
            assertEquals(HELLO, data.nextText());
            phone.awaitClose();                         // never paired: the slot comes free, pings or not
            assertEquals(StatusCode.POLICY_VIOLATION, phone.closeCode);
            assertEquals(Pairings.NOT_PAIRED, phone.closeReason);
            data.awaitClose();
        }
        assertEquals(429, phoneStatus(pcId, ip), "counted like refusals");
    }

    @Test
    void pairedPhoneOutlivesThePairingDeadline() throws Exception {
        startRelay(store, new Pairings.Timing(Duration.ofSeconds(5), Duration.ofSeconds(120), Duration.ofHours(1),
                Duration.ofMillis(300), Duration.ofSeconds(10)));
        Pair paired = pairedPhone();
        Thread.sleep(900);
        byte[] sentinel = bytes(16);
        paired.data.binary(sentinel);
        assertArrayEquals(sentinel, paired.phone.nextBinary());
        assertEquals(1, paired.phone.closed.getCount(), "a paired phone has no deadline");
    }

    @Test
    void largeTextClosesEverySocket() throws Exception {
        String big = "{\"type\":\"wake\",\"v\":1,\"pad\":\"" + "x".repeat(Pairings.MAX_TEXT) + "\"}";
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        Peer data = data(pcId, secret, incoming(control));
        phone.text(big);
        phone.awaitClose();
        assertEquals(StatusCode.MESSAGE_TOO_LARGE, phone.closeCode);
        data.awaitClose();
        control.text(big);
        control.awaitClose();
        assertEquals(StatusCode.MESSAGE_TOO_LARGE, control.closeCode);
    }

    @Test
    void textFloodClosesTheSocket() throws Exception {
        Peer control = control(pcId, secret);
        for (int i = 0; i < 200; i++) control.text("{\"type\":\"forget-push\",\"v\":1}");
        control.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, control.closeCode);

        Peer again = control(pcId, secret);
        Peer phone = phone(pcId, null);
        incoming(again);
        for (int i = 0; i < 200; i++) phone.text("not json");
        phone.awaitClose();
        assertEquals(StatusCode.POLICY_VIOLATION, phone.closeCode);
    }

    @Test
    void phoneCannotForgetPush() throws Exception {
        store.addPushTarget(pcId, "tok-a");
        Pair paired = pairedPhone();
        paired.phone.text(FORGET_PUSH);
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        server.pairings().flushStore();
        assertEquals(List.of("tok-a"), store.pushTargets(pcId));
        assertEquals(0, paired.data.got.size(), "not forwarded either");
    }

    @Test
    void phoneCannotWake() throws Exception {
        store.addPushTarget(pcId, "tok-a");
        Pair paired = pairedPhone();
        paired.phone.text(WAKE);
        paired.phone.binary(bytes(8));
        paired.data.nextBinary();
        assertEquals(0, push.pending());
    }

    // --- helpers ---

    private static final String WAKE = "{\"type\":\"wake\",\"v\":1}";
    private static final String FORGET_PUSH = "{\"type\":\"forget-push\",\"v\":1}";

    private record Pair(Peer control, Peer phone, Peer data) {
    }

    /** A phone that has received {@code paired}, with the PC's data socket open. */
    private Pair pairedPhone() throws Exception {
        return pairedPhone(pcId, secret);
    }

    private Pair pairedPhone(String pcId, String secret) throws Exception {
        Peer control = control(pcId, secret);
        Peer phone = phone(pcId, null);
        String connId = incoming(control);
        Peer data = data(pcId, secret, connId);
        control.text(new RelayMessage.Paired(connId).json());
        assertEquals(PAIRED, phone.nextText());
        return new Pair(control, phone, data);
    }

    private static void awaitTrue(java.util.function.BooleanSupplier condition, String what) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, what);
            Thread.sleep(20);
        }
    }

    private static String registerPush(String token) {
        return new RelayMessage.RegisterPush(token).json();
    }

    private byte[] bytes(int size) {
        byte[] out = new byte[size];
        random.nextBytes(out);
        return out;
    }

    private String incoming(Peer control) throws Exception {
        var node = json.readTree(control.nextText());
        assertEquals("incoming", node.get("type").asText(), node.toString());
        return node.get("connId").asText();
    }

    private Peer control(String id, String withSecret) throws Exception {
        return connect("/relay/pc", pcHeaders(id, withSecret));
    }

    private Peer data(String id, String withSecret, String connId) throws Exception {
        return connect("/relay/pc/" + connId, pcHeaders(id, withSecret));
    }

    private Peer phone(String id, String forwardedFor) throws Exception {
        return connect("/relay/phone/" + id, phoneHeaders(forwardedFor));
    }

    private int controlStatus(String id, String withSecret) throws Exception {
        return upgradeStatus("/relay/pc", pcHeaders(id, withSecret));
    }

    private int dataStatus(String id, String withSecret, String connId) throws Exception {
        return upgradeStatus("/relay/pc/" + connId, pcHeaders(id, withSecret));
    }

    private int phoneStatus(String id, String forwardedFor) throws Exception {
        return upgradeStatus("/relay/phone/" + id, phoneHeaders(forwardedFor));
    }

    private static Map<String, String> pcHeaders(String id, String withSecret) {
        return Map.of("Authorization", "Bearer " + withSecret, "X-Pc-Id", id);
    }

    private static Map<String, String> phoneHeaders(String forwardedFor) {
        return forwardedFor == null ? Map.of() : Map.of("X-Forwarded-For", forwardedFor);
    }

    private ClientUpgradeRequest request(String path, Map<String, String> headers) {
        ClientUpgradeRequest request = new ClientUpgradeRequest(uri(path));
        headers.forEach(request::setHeader);
        return request;
    }

    private Peer connect(String path, Map<String, String> headers) throws Exception {
        Peer peer = new Peer();
        client.connect(peer, request(path, headers)).get(5, TimeUnit.SECONDS);
        return peer;
    }

    private int upgradeStatus(String path, Map<String, String> headers) throws Exception {
        try {
            client.connect(new Peer(), request(path, headers)).get(5, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            return assertInstanceOf(UpgradeException.class, e.getCause()).getResponseStatusCode();
        }
        fail("the upgrade to " + path + " succeeded");
        return 0;
    }

    private URI uri(String path) {
        return URI.create("ws://127.0.0.1:" + server.port() + path);
    }

    /** One fake end: it records what arrives and when it closes. */
    public static final class Peer implements Session.Listener.AutoDemanding {
        final BlockingQueue<Object> got = new LinkedBlockingQueue<>();
        final CountDownLatch closed = new CountDownLatch(1);
        final AtomicInteger pongs = new AtomicInteger();
        volatile Session session;
        volatile int closeCode;
        volatile String closeReason;

        @Override
        public void onWebSocketOpen(Session opened) {
            session = opened;
        }

        @Override
        public void onWebSocketText(String message) {
            got.add(message);
        }

        @Override
        public void onWebSocketBinary(ByteBuffer payload, Callback callback) {
            byte[] copy = new byte[payload.remaining()];
            payload.get(copy);
            got.add(copy);
            callback.succeed();
        }

        @Override
        public void onWebSocketPong(ByteBuffer payload) {
            pongs.incrementAndGet();
        }

        @Override
        public void onWebSocketClose(int status, String reason, Callback callback) {
            closeCode = status;
            closeReason = reason;
            closed.countDown();
            callback.succeed();
        }

        @Override
        public void onWebSocketError(Throwable cause) {
            // A refused upgrade lands here too; the test reads it from the connect future.
        }

        void text(String message) {
            session.sendText(message, Callback.NOOP);
        }

        void binary(byte[] payload) {
            session.sendBinary(ByteBuffer.wrap(payload), Callback.NOOP);
        }

        Object next() throws InterruptedException {
            Object message = got.poll(5, TimeUnit.SECONDS);
            assertNotNull(message, "nothing arrived");
            return message;
        }

        String nextText() throws InterruptedException {
            return assertInstanceOf(String.class, next());
        }

        byte[] nextBinary() throws InterruptedException {
            return assertInstanceOf(byte[].class, next());
        }

        void awaitClose() throws InterruptedException {
            assertTrue(closed.await(5, TimeUnit.SECONDS), "the socket was not closed");
        }
    }
}
