// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** A {@link Store} in memory, for tests. It reads "now" from the clock it is given, so a test moves time by hand. */
public final class MemoryStore implements Store {

    private record Pc(byte[] secretHash, Instant lastSeen) {
    }

    private final Clock clock;
    private final Map<String, Pc> pcs = new ConcurrentHashMap<>();
    // Guarded by this. A token may be in several PCs' sets.
    private final Map<String, Set<String>> pcToTokens = new HashMap<>();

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

    /** Counts the batched sweeps, for tests. */
    private int sweeps;

    @Override
    public synchronized void seenAll(java.util.Collection<String> pcIds) {
        sweeps++;
        for (String pcId : pcIds) seen(pcId);
    }

    /** How many times {@link #seenAll} ran. */
    public synchronized int sweeps() {
        return sweeps;
    }

    @Override
    public synchronized void addPushTarget(String pcId, String fcmToken) {
        if (!pcs.containsKey(pcId)) throw new StoreException("Unknown PC", null);
        pcToTokens.computeIfAbsent(pcId, id -> new LinkedHashSet<>()).add(fcmToken);
    }

    @Override
    public synchronized boolean addPushTarget(String pcId, String fcmToken, int max) {
        if (!pcs.containsKey(pcId)) throw new StoreException("Unknown PC", null);
        Set<String> tokens = pcToTokens.computeIfAbsent(pcId, id -> new LinkedHashSet<>());
        if (tokens.contains(fcmToken)) return true;
        if (tokens.size() >= max) return false;
        tokens.add(fcmToken);
        return true;
    }

    @Override
    public synchronized List<String> pushTargets(String pcId) {
        return new ArrayList<>(pcToTokens.getOrDefault(pcId, Set.of()));
    }

    @Override
    public synchronized void removePushTarget(String fcmToken) {
        pcToTokens.values().forEach(tokens -> tokens.remove(fcmToken));
    }

    @Override
    public synchronized void removePushTarget(String pcId, String fcmToken) {
        Set<String> tokens = pcToTokens.get(pcId);
        if (tokens != null) tokens.remove(fcmToken);
    }

    @Override
    public synchronized void removePushTargets(String pcId) {
        pcToTokens.remove(pcId);
    }

    @Override
    public synchronized int deleteUnseenSince(Instant cutoff) {
        List<String> gone = pcs.entrySet().stream()
                .filter(e -> e.getValue().lastSeen().isBefore(cutoff))
                .map(Map.Entry::getKey)
                .toList();
        gone.forEach(id -> {
            pcs.remove(id);
            pcToTokens.remove(id);
        });
        return gone.size();
    }
}
