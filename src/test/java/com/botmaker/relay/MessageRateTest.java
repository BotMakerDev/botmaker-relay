// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MessageRateTest {

    @Test
    void burstThenRefillAtTheRate() {
        AtomicLong now = new AtomicLong(1_000);
        MessageRate rate = new MessageRate(now::get);
        for (int i = 0; i < MessageRate.BURST; i++) assertTrue(rate.tryTake(), "message " + i + " of the burst");
        assertFalse(rate.tryTake(), "past the burst");

        now.addAndGet(100_000_000L);                     // 0.1 s: one message back
        assertTrue(rate.tryTake());
        assertFalse(rate.tryTake());

        now.addAndGet(60_000_000_000L);                  // a minute: refilled to the burst, no more
        for (int i = 0; i < MessageRate.BURST; i++) assertTrue(rate.tryTake());
        assertFalse(rate.tryTake());
    }

    @Test
    void aClockGoingBackGivesNothing() {
        AtomicLong now = new AtomicLong(5_000_000_000L);
        MessageRate rate = new MessageRate(now::get);
        for (int i = 0; i < MessageRate.BURST; i++) rate.tryTake();
        now.set(0);
        assertFalse(rate.tryTake());
    }
}
