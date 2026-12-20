// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.push.PushSender;
import com.botmaker.relay.store.Store;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

/**
 * Wakes a PC's phones: a {@code wake} from the PC becomes one push to each token registered for it. At most one wake
 * per PC per minute is served; the others are dropped. A wake that could not be queued, or that found no target, gives
 * its minute back. {@link #wake} returns at once and the sending runs on the
 * executor, so a slow FCM never holds a socket thread.
 */
public final class Waker {

    static final Duration MIN_INTERVAL = Duration.ofMinutes(1);

    private final Store store;
    private final PushSender sender;
    private final Clock clock;
    private final Executor executor;

    // The last accepted wake of each PC, guarded by this; swept once a minute so the map stays small.
    private final Map<String, Instant> last = new HashMap<>();
    private Instant nextSweep = Instant.MIN;

    public Waker(Store store, PushSender sender, Clock clock, Executor executor) {
        this.store = store;
        this.sender = sender;
        this.clock = clock;
        this.executor = executor;
    }

    /** Asks for a push to every phone of {@code pcId}; dropped when the PC woke less than a minute ago. */
    public void wake(String pcId) {
        Instant stamp = accept(pcId);
        if (stamp == null) return;
        try {
            executor.execute(() -> deliver(pcId, stamp));
        } catch (RejectedExecutionException e) {
            release(pcId, stamp);
            RelayServer.log("wake-dropped", Map.of("pcId", pcId, "reason", "push queue full"));
        }
    }

    /** Takes the PC's minute: the time of this wake, or null when the PC woke less than a minute ago. */
    private synchronized Instant accept(String pcId) {
        Instant now = clock.instant();
        if (!now.isBefore(nextSweep)) {
            last.values().removeIf(at -> !now.isBefore(at.plus(MIN_INTERVAL)));
            nextSweep = now.plus(MIN_INTERVAL);
        }
        Instant before = last.get(pcId);
        if (before != null && now.isBefore(before.plus(MIN_INTERVAL))) return null;
        last.put(pcId, now);
        return now;
    }

    /** Gives the minute back, unless a later wake has taken it since. */
    private synchronized void release(String pcId, Instant stamp) {
        last.remove(pcId, stamp);
    }

    /** How many PCs are remembered, for tests. */
    synchronized int trackedCount() {
        return last.size();
    }

    private void deliver(String pcId, Instant stamp) {
        List<String> targets;
        try {
            targets = store.pushTargets(pcId);
        } catch (RuntimeException e) {
            release(pcId, stamp);
            RelayServer.log("wake-failed", Map.of("pcId", pcId, "error", e.getClass().getSimpleName()));
            return;
        }
        if (targets.isEmpty()) release(pcId, stamp);     // nothing to wake: the minute is not used up
        int sent = 0;
        int gone = 0;
        int failed = 0;
        for (String token : targets) {
            PushSender.Result result;
            try {
                result = sender.send(token);
            } catch (RuntimeException e) {
                result = PushSender.Result.FAILED;
            }
            switch (result) {
                case SENT -> sent++;
                case GONE -> {
                    gone++;
                    forget(token);
                }
                case FAILED -> failed++;
            }
        }
        // Counts only: a token is a credential for pushing to a phone, so it is not logged at all.
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("pcId", pcId);
        line.put("targets", targets.size());
        line.put("sent", sent);
        line.put("gone", gone);
        line.put("failed", failed);
        RelayServer.log("wake", line);
    }

    private void forget(String token) {
        try {
            store.removePushTarget(token);
        } catch (RuntimeException e) {
            RelayServer.log("push-target-remove-failed", Map.of("error", e.getClass().getSimpleName()));
        }
    }
}
