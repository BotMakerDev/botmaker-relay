// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.util.function.LongSupplier;

/**
 * How many text messages one socket may send: a bucket of {@link #BURST} that refills at {@link #PER_SECOND} a
 * second. A real PC or phone sends a handful of relay messages per connection (a hello, a push token, a
 * {@code paired} per phone, a wake a minute); a socket that empties the bucket is flooding, and is closed.
 */
final class MessageRate {

    static final int BURST = 20;
    static final int PER_SECOND = 10;
    private static final long NANOS_PER_MESSAGE = 1_000_000_000L / PER_SECOND;

    private final LongSupplier nanos;
    private double tokens = BURST;
    private long last;

    MessageRate(LongSupplier nanos) {
        this.nanos = nanos;
        this.last = nanos.getAsLong();
    }

    /** Takes one message; false when the socket is over its rate. */
    synchronized boolean tryTake() {
        long now = nanos.getAsLong();
        long elapsed = Math.max(0, now - last);
        last = now;
        tokens = Math.min(BURST, tokens + (double) elapsed / NANOS_PER_MESSAGE);
        if (tokens < 1) return false;
        tokens -= 1;
        return true;
    }
}
