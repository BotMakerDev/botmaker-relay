// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/** At most {@code limit} accepted tries per key inside a rolling {@code window}. A refused try is not counted. */
final class RateLimiter {

    private static final int SWEEP_ABOVE = 10_000;

    private final int limit;
    private final Duration window;
    private final Clock clock;
    private final Map<String, Deque<Instant>> tries = new HashMap<>();

    RateLimiter(int limit, Duration window, Clock clock) {
        this.limit = limit;
        this.window = window;
        this.clock = clock;
    }

    synchronized boolean tryAcquire(String key) {
        Instant now = clock.instant();
        Instant oldest = now.minus(window);
        if (tries.size() > SWEEP_ABOVE) {
            tries.values().removeIf(d -> d.isEmpty() || !d.peekLast().isAfter(oldest));
        }
        Deque<Instant> mine = tries.computeIfAbsent(key, k -> new ArrayDeque<>());
        while (!mine.isEmpty() && !mine.peekFirst().isAfter(oldest)) mine.pollFirst();
        if (mine.size() >= limit) return false;
        mine.addLast(now);
        return true;
    }
}
