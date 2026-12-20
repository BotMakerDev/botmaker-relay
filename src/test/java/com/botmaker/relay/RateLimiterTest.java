// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    void anIpv6AddressCountsByItsSlash64() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
        RateLimiter limiter = new RateLimiter(1, Duration.ofMinutes(1), clock);
        assertTrue(limiter.tryAcquire("2001:db8:1:2::1"));
        assertFalse(limiter.tryAcquire("2001:db8:1:2:ffff:ffff:ffff:9"), "same /64");
        assertFalse(limiter.tryAcquire("2001:0db8:0001:0002:0000:0000:0000:0042"), "same /64, written long");
        assertTrue(limiter.tryAcquire("2001:db8:1:3::1"), "the next /64");
        assertTrue(limiter.tryAcquire("192.0.2.1"));
        assertTrue(limiter.tryAcquire("192.0.2.2"), "IPv4 counts per address");
        assertEquals("2001:db8:1:2::/64", RateLimiter.key("2001:db8:1:2:aaaa::1"));
        assertEquals("192.0.2.1", RateLimiter.key("192.0.2.1"));
        assertEquals("not an address", RateLimiter.key("not an address"));
    }

    @Test
    void expiredKeysAreForgotten() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
        RateLimiter limiter = new RateLimiter(5, Duration.ofMinutes(1), clock);
        for (int i = 0; i < 1000; i++) assertTrue(limiter.tryAcquire("192.0.2." + i));
        assertEquals(1000, limiter.size());
        clock.advance(Duration.ofMinutes(2));
        assertTrue(limiter.tryAcquire("198.51.100.1"));
        assertEquals(1, limiter.size(), "a try after a full window drops every expired key");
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
