// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.push.PushSender;
import com.botmaker.relay.store.MemoryStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link Waker} with a fake sender, a direct executor and a clock moved by hand. */
class WakerTest {

    private static final Instant T0 = Instant.parse("2026-12-20T10:00:00Z");
    private static final String TOKEN_A = "token-a-0123456789abcdef";
    private static final String TOKEN_B = "token-b-0123456789abcdef";

    private MutableClock clock;
    private MemoryStore store;
    private RecordingPush push;
    private Waker waker;
    private String pcId;

    @BeforeEach
    void start() {
        clock = new MutableClock(T0);
        store = new MemoryStore(clock);
        push = new RecordingPush();
        waker = new Waker(store, push, clock, Runnable::run);
        pcId = Ids.pcId();
        store.addPc(pcId, Ids.hash(Ids.secret()));
        store.addPushTarget(pcId, TOKEN_A);
        store.addPushTarget(pcId, TOKEN_B);
    }

    @Test
    void wakeSendsToEveryTarget() throws Exception {
        waker.wake(pcId);
        Set<String> got = new HashSet<>(List.of(push.next(), push.next()));
        assertEquals(Set.of(TOKEN_A, TOKEN_B), got);
        assertEquals(0, push.pending());
    }

    @Test
    void wakeAtMostOncePerMinute() throws Exception {
        waker.wake(pcId);
        push.next();
        push.next();
        waker.wake(pcId);
        clock.advance(Duration.ofSeconds(59));
        waker.wake(pcId);
        assertEquals(0, push.pending(), "59 s after the last wake is too soon");
        clock.advance(Duration.ofSeconds(1));
        waker.wake(pcId);
        assertEquals(2, push.pending(), "a minute after: one wake, two targets");
    }

    @Test
    void eachPcHasItsOwnMinute() {
        String other = Ids.pcId();
        store.addPc(other, Ids.hash(Ids.secret()));
        store.addPushTarget(other, "other-token-0123456789");
        waker.wake(pcId);
        waker.wake(other);
        assertEquals(3, push.pending());
    }

    @Test
    void goneTokenDeleted() throws Exception {
        push.answer(TOKEN_A, PushSender.Result.GONE);
        waker.wake(pcId);
        assertEquals(List.of(TOKEN_B), store.pushTargets(pcId));
    }

    @Test
    void failedTokenKept() {
        push.answer(TOKEN_A, PushSender.Result.FAILED);
        waker.wake(pcId);
        assertEquals(Set.of(TOKEN_A, TOKEN_B), new HashSet<>(store.pushTargets(pcId)));
    }

    @Test
    void senderThatThrowsDoesNotStopTheOthers() throws Exception {
        push.fail(TOKEN_A, new IllegalStateException("boom"));
        waker.wake(pcId);
        Set<String> got = new HashSet<>(List.of(push.next(), push.next()));
        assertEquals(Set.of(TOKEN_A, TOKEN_B), got);
        assertEquals(2, store.pushTargets(pcId).size());
    }

    @Test
    void wakeReturnsBeforeSending() {
        List<Runnable> queued = new ArrayList<>();
        Executor queue = queued::add;
        Waker async = new Waker(store, push, clock, queue);
        async.wake(pcId);
        assertEquals(0, push.pending(), "nothing is sent on the caller's thread");
        assertEquals(1, queued.size());
        queued.getFirst().run();
        assertEquals(2, push.pending());
    }

    @Test
    void rejectedWakeGivesTheMinuteBack() {
        boolean[] full = {true};
        Executor flaky = task -> {
            if (full[0]) throw new java.util.concurrent.RejectedExecutionException("full");
            task.run();
        };
        Waker flakyWaker = new Waker(store, push, clock, flaky);
        flakyWaker.wake(pcId);
        assertEquals(0, push.pending());
        assertEquals(0, flakyWaker.trackedCount(), "the rejected wake is not remembered");
        full[0] = false;
        flakyWaker.wake(pcId);                           // same instant: the minute was not used up
        assertEquals(2, push.pending());
    }

    @Test
    void unknownPcWakesNobody() {
        waker.wake(Ids.pcId());
        assertEquals(0, push.pending());
    }

    @Test
    void wakeWithNoTargetsKeepsTheMinute() {
        String lonely = Ids.pcId();
        store.addPc(lonely, Ids.hash(Ids.secret()));
        waker.wake(lonely);
        assertEquals(0, push.pending());
        assertEquals(0, waker.trackedCount(), "nothing was sent: nothing is remembered");
        store.addPushTarget(lonely, "late-token-0123456789");
        waker.wake(lonely);                              // same instant: allowed
        assertEquals(1, push.pending());
        waker.wake(lonely);                              // now the minute counts
        assertEquals(1, push.pending());
    }

    @Test
    void rateMapIsSwept() {
        Waker queued = new Waker(store, push, clock, task -> {
        });                                              // accepts the jobs and never runs them
        waker = queued;
        for (int i = 0; i < 100; i++) waker.wake(Ids.pcId());
        assertEquals(100, waker.trackedCount());
        clock.advance(Duration.ofMinutes(2));
        waker.wake(pcId);
        assertEquals(1, waker.trackedCount(), "the entries older than a minute are gone");
    }

    @Test
    void logLineHasCountsAndNoToken() {
        push.answer(TOKEN_A, PushSender.Result.GONE);
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        PrintStream original = System.out;
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            waker.wake(pcId);
        } finally {
            System.setOut(original);
        }
        String out = captured.toString(StandardCharsets.UTF_8);
        assertTrue(out.contains("\"event\":\"wake\""), out);
        assertTrue(out.contains("\"pcId\":\"" + pcId + "\""), out);
        assertTrue(out.contains("\"targets\":2"), out);
        assertTrue(out.contains("\"sent\":1"), out);
        assertTrue(out.contains("\"gone\":1"), out);
        assertTrue(out.contains("\"failed\":0"), out);
        assertFalse(out.contains(TOKEN_A) || out.contains(TOKEN_B), "no full FCM token in a log: " + out);
    }
}
