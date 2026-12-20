// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import com.botmaker.relay.Ids;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MemoryStoreTest {

    @Test
    void tokenSharedByTwoPcs() {
        MemoryStore store = new MemoryStore(Clock.systemUTC());
        String a = Ids.pcId();
        String b = Ids.pcId();
        store.addPc(a, Ids.hash("a"));
        store.addPc(b, Ids.hash("b"));
        store.addPushTarget(a, "shared");
        store.addPushTarget(b, "shared");
        store.addPushTarget(b, "shared");                // the same pair again changes nothing
        assertEquals(List.of("shared"), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b));

        store.removePushTargets(a);
        assertEquals(List.of(), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b), "forgetting one PC's tokens leaves the other's");

        store.addPushTarget(a, "shared");
        store.removePushTarget(a, "shared");             // the phone unpaired from a only
        assertEquals(List.of(), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b), "b keeps the phone's registration");
        store.removePushTarget(Ids.pcId(), "shared");    // an unknown PC: nothing to remove, no error

        store.addPushTarget(a, "shared");
        store.removePushTarget("shared");                // FCM says it is gone: gone for every PC
        assertEquals(List.of(), store.pushTargets(a));
        assertEquals(List.of(), store.pushTargets(b));
    }
}
