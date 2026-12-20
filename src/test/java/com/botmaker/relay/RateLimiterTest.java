// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RateLimiterTest {

    @Test
    void allowsTheLimitThenRefusesUntilTheWindowRolls() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
        RateLimiter limiter = new RateLimiter(3, Duration.ofHours(1), clock);

        assertTrue(limiter.tryAcquire("a"));
        clock.advance(Duration.ofMinutes(10));
        assertTrue(limiter.tryAcquire("a"));
        assertTrue(limiter.tryAcquire("a"));
        assertFalse(limiter.tryAcquire("a"), "the 4th inside the hour");
        assertTrue(limiter.tryAcquire("b"), "another key has its own count");

        clock.advance(Duration.ofMinutes(50));          // the first one is now an hour old
        assertTrue(limiter.tryAcquire("a"));
        assertFalse(limiter.tryAcquire("a"), "the two from minute 10 still count");

        clock.advance(Duration.ofMinutes(11));          // minute 71: the two from minute 10 have expired
        assertTrue(limiter.tryAcquire("a"));
    }

    @Test
    void aRefusedTryDoesNotCount() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
        RateLimiter limiter = new RateLimiter(1, Duration.ofHours(1), clock);
        assertTrue(limiter.tryAcquire("a"));
        for (int i = 0; i < 5; i++) {
            clock.advance(Duration.ofMinutes(5));
            assertFalse(limiter.tryAcquire("a"));
        }
        clock.advance(Duration.ofMinutes(36));          // 61 minutes after the one accepted try
        assertTrue(limiter.tryAcquire("a"));
    }
}
