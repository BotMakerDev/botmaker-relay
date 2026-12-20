// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.util.Arrays;
import java.util.function.LongSupplier;

/**
 * A token bucket for a byte rate: a second's worth of bytes may pass at once (the burst), then the rate holds.
 * {@link #delayNanos} charges the bytes and says how long to wait before they may pass; the caller does the waiting
 * (never by sleeping a Jetty thread). One bucket serves many sockets, so every method is thread-safe.
 *
 * <p>It also measures what was charged over the last two seconds, for {@link #saturated()}.
 */
final class Throttle {

    private static final double NANOS = 1_000_000_000d;
    private static final long SLOT_NANOS = 100_000_000L;
    private static final int SLOTS = 20;
    private static final double SATURATED_SHARE = 0.9;

    private final long bytesPerSecond;
    private final LongSupplier nanoTime;

    // Guarded by this. The tokens go negative when a frame is charged beyond the budget: that is the debt to wait out.
    private double tokens;
    private long last;
    // Bytes charged per 100 ms slot of the last two seconds; a slot is stale when its stamp is not its slot's number.
    private final long[] charged = new long[SLOTS];
    private final long[] stamps = new long[SLOTS];

    /** {@code nanoTime} is a monotonic source like {@link System#nanoTime}: only differences mean anything. */
    Throttle(long bytesPerSecond, LongSupplier nanoTime) {
        if (bytesPerSecond <= 0) throw new IllegalArgumentException("rate must be positive: " + bytesPerSecond);
        this.bytesPerSecond = bytesPerSecond;
        this.nanoTime = nanoTime;
        this.tokens = bytesPerSecond;
        this.last = nanoTime.getAsLong();
        Arrays.fill(stamps, Long.MIN_VALUE);
    }

    /** Charges {@code bytes}; answers how long they must wait before passing, 0 while within the budget. */
    synchronized long delayNanos(int bytes) {
        long now = nanoTime.getAsLong();
        if (now > last) {
            // In double, then clamped to the burst: a long product would overflow after minutes of idle.
            tokens = Math.min(bytesPerSecond, tokens + (double) (now - last) / NANOS * bytesPerSecond);
            last = now;
        }
        tokens -= bytes;
        record(now, bytes);
        return tokens >= 0 ? 0 : (long) Math.ceil(-tokens * NANOS / bytesPerSecond);
    }

    /** Whether the last two seconds carried at least 90 % of the rate. */
    synchronized boolean saturated() {
        long slot = Math.floorDiv(nanoTime.getAsLong(), SLOT_NANOS);
        long sum = 0;
        for (int i = 0; i < SLOTS; i++) {
            if (stamps[i] > slot - SLOTS && stamps[i] <= slot) sum += charged[i];
        }
        double window = SLOTS * SLOT_NANOS / NANOS;
        return sum >= SATURATED_SHARE * bytesPerSecond * window;
    }

    private void record(long now, int bytes) {
        long slot = Math.floorDiv(now, SLOT_NANOS);
        int at = (int) Math.floorMod(slot, (long) SLOTS);
        if (stamps[at] != slot) {
            stamps[at] = slot;
            charged[at] = 0;
        }
        charged[at] += bytes;
    }
}
