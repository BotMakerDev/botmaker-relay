// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SendCapsTest {

    private static final Instant T0 = Instant.parse("2026-12-21T10:00:00Z");

    @Test
    void eleventhSendInAnHourIsBusy() {
        SendCaps caps = new SendCaps();
        for (int i = 0; i < SendCaps.PER_ACCOUNT; i++) {
            assertTrue(caps.tryTake("uid-a", "pc-" + i, T0.plusSeconds(i)), "send " + (i + 1));
        }
        assertFalse(caps.tryTake("uid-a", "pc-x", T0.plusSeconds(60)));
        assertTrue(caps.tryTake("uid-b", "pc-y", T0.plusSeconds(60)), "another account has its own hour");
        assertTrue(caps.tryTake("uid-a", "pc-x", T0.plus(Duration.ofHours(1))), "the first send left the window");
    }

    @Test
    void onePcTakesOneSendEvery30Seconds() {
        SendCaps caps = new SendCaps();
        assertTrue(caps.tryTake("uid-a", "pc", T0));
        assertFalse(caps.tryTake("uid-a", "pc", T0.plusSeconds(29)));
        assertTrue(caps.tryTake("uid-a", "other", T0.plusSeconds(29)), "another PC is free");
        assertTrue(caps.tryTake("uid-a", "pc", T0.plusSeconds(30)));
    }

    @Test
    void aRefusedSendTakesNothing() {
        SendCaps caps = new SendCaps();
        assertTrue(caps.tryTake("uid-a", "pc", T0));
        for (int i = 0; i < 20; i++) assertFalse(caps.tryTake("uid-a", "pc", T0.plusSeconds(1)));
        for (int i = 1; i < SendCaps.PER_ACCOUNT; i++) {
            assertTrue(caps.tryTake("uid-a", "pc-" + i, T0.plusSeconds(2)), "refusals did not count");
        }
    }

    @Test
    void sweepForgetsOnlyWhatNoCapNeeds() {
        SendCaps caps = new SendCaps();
        assertTrue(caps.tryTake("uid-a", "pc", T0));
        caps.sweep(T0.plusSeconds(10));
        assertFalse(caps.tryTake("uid-a", "pc", T0.plusSeconds(10)), "still within 30 s");
        caps.sweep(T0.plus(Duration.ofHours(2)));
        assertTrue(caps.tryTake("uid-a", "pc", T0.plus(Duration.ofHours(2))));
    }

    @Test
    void repoShape() {
        assertTrue(SendCaps.isRepo("LiQiyeDev/SwordXStaff"));
        assertTrue(SendCaps.isRepo("a-b/x.y_z-1"));
        assertTrue(SendCaps.isRepo("a/..x"), "only . and .. alone are refused");
        for (String bad : new String[]{null, "", "x", "a/b/c", "../x", "x/..", "x/.", "-x/y", "x-/y", "a--b/y",
                "x y/z", "x/" + "r".repeat(101), "o".repeat(40) + "/y"}) {
            assertFalse(SendCaps.isRepo(bad), String.valueOf(bad));
        }
    }
}
