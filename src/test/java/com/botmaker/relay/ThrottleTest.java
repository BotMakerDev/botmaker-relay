// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.LongSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThrottleTest {

    private static final long MS = 1_000_000L;

    private final Ticker clock = new Ticker();

    /** A monotonic source a test moves by hand; its origin is arbitrary, like {@link System#nanoTime}. */
    private static final class Ticker implements LongSupplier {
        private long nanos = -5_000_000_000_000L;

        void advance(Duration by) {
            nanos += by.toNanos();
        }

        @Override
        public long getAsLong() {
            return nanos;
        }
    }

    @Test
    void longIdleNeverOverflowsAtTheTotalRate() {
        Throttle total = new Throttle(18_750_000, clock);       // 150 Mbit/s
        total.delayNanos(1_000_000);
        clock.advance(Duration.ofMinutes(10));
        assertEquals(0, total.delayNanos(1), "a quiet 10 minutes must not leave a debt");
    }

    @Test
    void longIdleNeverOverflowsAtTheSocketRate() {
        Throttle socket = new Throttle(375_000, clock);         // 3 Mbit/s
        socket.delayNanos(1_000_000);
        clock.advance(Duration.ofHours(24));
        assertEquals(0, socket.delayNanos(1));
    }

    @Test
    void idleDelayIsBoundedByTheFrameBeyondTheBurst() {
        long rate = 375_000;
        for (Duration idle : List.of(Duration.ofSeconds(1), Duration.ofMinutes(10), Duration.ofHours(7),
                Duration.ofDays(30), Duration.ofDays(3000))) {
            Throttle throttle = new Throttle(rate, clock);
            clock.advance(idle);
            int frame = 2_000_000;
            long most = (frame - rate) * 1_000_000_000L / rate;
            assertEquals(most, throttle.delayNanos(frame), 2, "after " + idle);
        }
    }

    @Test
    void aClockThatStandsStillOrJumpsBackGivesNoRefill() {
        Throttle throttle = new Throttle(1000, clock);
        assertEquals(0, throttle.delayNanos(1000));
        clock.advance(Duration.ofSeconds(-5));
        assertEquals(500 * MS, throttle.delayNanos(500), "no credit for time going back");
    }

    @Test
    void throttleDelaysPastRate() {
        Throttle throttle = new Throttle(1000, clock);
        assertEquals(0, throttle.delayNanos(600), "inside the one-second burst");
        assertEquals(0, throttle.delayNanos(400), "the burst's last byte");
        assertEquals(500 * MS, throttle.delayNanos(500), "past it: 500 bytes at 1000 B/s");
        assertEquals(1500 * MS, throttle.delayNanos(1000), "the debt grows with every frame charged");

        clock.advance(Duration.ofMillis(1500));
        assertEquals(0, throttle.delayNanos(0), "the debt was waited out");
        assertEquals(250 * MS, throttle.delayNanos(250), "and the bucket is empty, not full");
    }

    @Test
    void burstIsOneSecondAndNoMore() {
        Throttle throttle = new Throttle(1000, clock);
        assertEquals(0, throttle.delayNanos(1000));
        clock.advance(Duration.ofSeconds(60));
        assertEquals(0, throttle.delayNanos(1000), "refilled");
        assertEquals(1 * MS, throttle.delayNanos(1), "but not beyond a second's worth, however long it rested");
    }

    @Test
    void refillsWithTime() {
        Throttle throttle = new Throttle(1000, clock);
        assertEquals(1000 * MS, throttle.delayNanos(2000));
        clock.advance(Duration.ofMillis(400));
        assertEquals(600 * MS, throttle.delayNanos(0), "400 ms of the 1000 ms debt are gone");
    }

    @Test
    void rateMustBePositive() {
        assertThrows(IllegalArgumentException.class, () -> new Throttle(0, clock));
    }

    @Test
    void everyThreadIsCharged() throws Exception {
        Throttle throttle = new Throttle(1_000_000, clock);
        List<Thread> threads = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            Thread thread = new Thread(() -> {
                for (int i = 0; i < 1000; i++) throttle.delayNanos(1000);
            });
            threads.add(thread);
            thread.start();
        }
        for (Thread thread : threads) thread.join();
        // 8 000 000 bytes against a 1 000 000 burst on a frozen clock: 7 s of debt, none lost to a race.
        assertEquals(7_000 * MS, throttle.delayNanos(0));
    }

    @Test
    void saturatedWhenTheLastTwoSecondsCarryNinetyPercent() {
        Throttle throttle = new Throttle(10_000, clock);
        assertFalse(throttle.saturated(), "nothing yet");
        for (int i = 0; i < 20; i++) {
            throttle.delayNanos(1000);              // 10 000 B/s for two seconds
            clock.advance(Duration.ofMillis(100));
        }
        assertTrue(throttle.saturated());

        clock.advance(Duration.ofSeconds(2));
        assertFalse(throttle.saturated(), "two quiet seconds do");
    }

    @Test
    void notSaturatedBelowNinetyPercent() {
        Throttle throttle = new Throttle(10_000, clock);
        for (int i = 0; i < 20; i++) {
            throttle.delayNanos(800);               // 8 000 B/s: 80 %
            clock.advance(Duration.ofMillis(100));
        }
        assertFalse(throttle.saturated());
    }

    @Test
    void oneBigFrameSaturates() {
        Throttle throttle = new Throttle(10_000, clock);
        throttle.delayNanos(19_000);
        assertTrue(throttle.saturated(), "19 000 bytes in the last two seconds is over 90 % of 20 000");
    }
}
