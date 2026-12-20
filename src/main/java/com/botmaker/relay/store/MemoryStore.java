// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** A {@link Store} in memory, for tests. It reads "now" from the clock it is given, so a test moves time by hand. */
public final class MemoryStore implements Store {

    private record Pc(byte[] secretHash, Instant lastSeen) {
    }

    private final Clock clock;
    private final Map<String, Pc> pcs = new ConcurrentHashMap<>();
    private final Map<String, String> tokenToPc = new ConcurrentHashMap<>();

    public MemoryStore(Clock clock) {
        this.clock = clock;
    }

    @Override
    public synchronized void addPc(String pcId, byte[] secretHash) {
        if (pcs.containsKey(pcId)) throw new StoreException("PC already exists", null);
        pcs.put(pcId, new Pc(secretHash.clone(), clock.instant()));
    }

    @Override
    public boolean checkPc(String pcId, byte[] secretHash) {
        Pc pc = pcs.get(pcId);
        return pc != null && MessageDigest.isEqual(pc.secretHash(), secretHash);
    }

    @Override
    public synchronized void seen(String pcId) {
        pcs.computeIfPresent(pcId, (id, pc) -> new Pc(pc.secretHash(), clock.instant()));
    }

    @Override
    public synchronized void addPushTarget(String pcId, String fcmToken) {
        if (!pcs.containsKey(pcId)) throw new StoreException("Unknown PC", null);
        tokenToPc.put(fcmToken, pcId);
    }

    @Override
    public List<String> pushTargets(String pcId) {
        List<String> tokens = new ArrayList<>();
        tokenToPc.forEach((token, pc) -> {
            if (pc.equals(pcId)) tokens.add(token);
        });
        return tokens;
    }

    @Override
    public void removePushTarget(String fcmToken) {
        tokenToPc.remove(fcmToken);
    }

    @Override
    public void removePushTargets(String pcId) {
        tokenToPc.values().removeIf(pcId::equals);
    }

    @Override
    public synchronized int deleteUnseenSince(Instant cutoff) {
        List<String> gone = pcs.entrySet().stream()
                .filter(e -> e.getValue().lastSeen().isBefore(cutoff))
                .map(Map.Entry::getKey)
                .toList();
        gone.forEach(id -> {
            pcs.remove(id);
            removePushTargets(id);
        });
        return gone.size();
    }
}
