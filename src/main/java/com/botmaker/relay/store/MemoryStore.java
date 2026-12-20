// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import com.botmaker.relay.Ids;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
            owners.remove(id);
            pcNames.remove(id);
            rekey.remove(id);
            dropPcTies(id);
        });
        return gone.size();
    }

    // ---- Accounts. Same rules as PostgresStore; all of it guarded by this.

    private record Device(String uid, String name, byte[] publicKey, Instant created, Instant lastSeen) {
    }

    private record Join(String requestId, String pcId, String deviceId, byte[] commit, String opener, boolean revealed,
                        Instant created) {
        Join withCommit(byte[] newCommit) {
            return new Join(requestId, pcId, deviceId, newCommit, opener, revealed, created);
        }

        Join openedBy(String by) {
            return new Join(requestId, pcId, deviceId, commit, by, revealed, created);
        }

        Join asRevealed() {
            return new Join(requestId, pcId, deviceId, commit, opener, true, created);
        }
    }

    private record Sealed(byte[] blob, Instant created) {
    }

    private static final Duration JOIN_TTL = Duration.ofMinutes(10);
    private static final Duration SEALED_TTL = Duration.ofDays(30);
    private static final Duration ACCOUNT_TTL = Duration.ofDays(2 * 365);
    private static final int MAX_JOINS_PER_PC = 3;
    private static final int MAX_JOINS_PER_ACCOUNT = 10;

    private final Map<String, Instant> accounts = new LinkedHashMap<>();       // uid -> last seen
    private final Map<String, String> owners = new HashMap<>();                // pcId -> uid
    private final Map<String, String> pcNames = new HashMap<>();
    private final Map<String, Long> rekey = new HashMap<>();                   // pcId -> generation, while due
    private long rekeyGenerations;

    /** Marks the PC {@code rekey_due} with a new generation. */
    private void markRekey(String pcId) {
        rekey.put(pcId, ++rekeyGenerations);
    }
    private final Map<String, Device> devices = new LinkedHashMap<>();         // deviceId -> device
    private final Map<String, Set<String>> approvals = new HashMap<>();        // pcId -> deviceIds
    private final Map<String, Join> joins = new LinkedHashMap<>();             // requestId -> join
    private final Map<String, Map<String, Sealed>> sealed = new HashMap<>();   // deviceId -> pcId -> blob

    @Override
    public synchronized void touchAccount(String uid) {
        accounts.put(uid, clock.instant());
    }

    @Override
    public synchronized boolean claimPc(String pcId, String uid, String name) {
        if (!pcs.containsKey(pcId)) return false;
        String owner = owners.get(pcId);
        if (owner != null && !owner.equals(uid)) return false;
        owners.put(pcId, uid);
        pcNames.put(pcId, name);
        touchAccount(uid);
        return true;
    }

    @Override
    public synchronized void releasePc(String pcId, String uid) {
        if (!uid.equals(owners.get(pcId))) return;
        owners.remove(pcId);
        pcNames.remove(pcId);
        dropPcTies(pcId);
        markRekey(pcId);
    }

    /** A PC with no owner holds no approvals, join requests or sealed pairings. */
    private void dropPcTies(String pcId) {
        approvals.remove(pcId);
        joins.values().removeIf(j -> j.pcId().equals(pcId));
        sealed.values().forEach(byPc -> byPc.remove(pcId));
    }

    @Override
    public synchronized List<PcRow> pcsOf(String uid, String deviceId) {
        Device device = deviceId == null ? null : devices.get(deviceId);
        boolean deviceIsUids = device != null && device.uid().equals(uid);
        return owners.entrySet().stream()
                .filter(e -> e.getValue().equals(uid))
                .map(Map.Entry::getKey)
                .sorted()
                .map(pcId -> new PcRow(pcId, pcNames.getOrDefault(pcId, ""),
                        deviceIsUids && approvals.getOrDefault(pcId, Set.of()).contains(deviceId)))
                .toList();
    }

    @Override
    public synchronized Optional<String> addDevice(String uid, byte[] publicKey, String name) {
        touchAccount(uid);
        if (devices.values().stream().filter(d -> d.uid().equals(uid)).count() >= MAX_DEVICES_PER_ACCOUNT) {
            return Optional.empty();
        }
        String deviceId = Ids.deviceId();
        Instant now = clock.instant();
        devices.put(deviceId, new Device(uid, name, publicKey.clone(), now, now));
        return Optional.of(deviceId);
    }

    @Override
    public synchronized List<DeviceRow> devicesOf(String uid) {
        return devices.entrySet().stream()
                .filter(e -> e.getValue().uid().equals(uid))
                .map(e -> new DeviceRow(e.getKey(), e.getValue().name(), e.getValue().publicKey().clone(),
                        e.getValue().lastSeen()))
                .toList();
    }

    @Override
    public synchronized List<String> removeDevice(String uid, String deviceId) {
        Device device = devices.get(deviceId);
        if (device == null || !device.uid().equals(uid)) return List.of();
        List<String> pcIds = approvals.entrySet().stream()
                .filter(e -> e.getValue().contains(deviceId))
                .map(Map.Entry::getKey)
                .toList();
        forgetDevice(deviceId);
        pcIds.forEach(this::markRekey);
        return pcIds;
    }

    private void forgetDevice(String deviceId) {
        devices.remove(deviceId);
        approvals.values().forEach(ids -> ids.remove(deviceId));
        joins.values().removeIf(j -> j.deviceId().equals(deviceId));
        sealed.remove(deviceId);
    }

    @Override
    public synchronized void approve(String pcId, String deviceId) {
        Device device = devices.get(deviceId);
        String owner = owners.get(pcId);
        if (device == null || owner == null || !owner.equals(device.uid())) return;
        approvals.computeIfAbsent(pcId, id -> new HashSet<>()).add(deviceId);
    }

    @Override
    public synchronized boolean isApproved(String pcId, String deviceId) {
        return approvals.getOrDefault(pcId, Set.of()).contains(deviceId);
    }

    @Override
    public synchronized Optional<JoinRow> addJoin(String uid, String pcId, String deviceId, byte[] commit) {
        Device device = devices.get(deviceId);
        if (device == null || !device.uid().equals(uid) || !uid.equals(owners.get(pcId))) return Optional.empty();
        Instant live = clock.instant().minus(JOIN_TTL);
        List<Join> pending = joins.values().stream().filter(j -> j.created().isAfter(live)).toList();
        for (Join j : pending) {
            if (j.pcId().equals(pcId) && j.deviceId().equals(deviceId)) {
                Join kept = j.opener() == null ? j.withCommit(commit.clone()) : j;
                joins.put(kept.requestId(), kept);
                return Optional.of(row(kept, device));
            }
        }
        if (pending.stream().filter(j -> j.pcId().equals(pcId)).count() >= MAX_JOINS_PER_PC) return Optional.empty();
        if (pending.stream().filter(j -> devices.get(j.deviceId()).uid().equals(uid)).count()
                >= MAX_JOINS_PER_ACCOUNT) {
            return Optional.empty();
        }
        Join join = new Join(Ids.joinId(), pcId, deviceId, commit.clone(), null, false, clock.instant());
        joins.put(join.requestId(), join);
        return Optional.of(row(join, device));
    }

    private static JoinRow row(Join j, Device device) {
        return new JoinRow(j.requestId(), j.pcId(), j.deviceId(), device.name(), device.publicKey().clone(),
                j.commit().clone(), j.opener(), j.revealed(), j.created());
    }

    /** The PC's live join request {@code requestId}, or null. */
    private Join liveJoin(String pcId, String requestId) {
        Join join = joins.get(requestId);
        if (join == null || !join.pcId().equals(pcId) || !join.created().isAfter(clock.instant().minus(JOIN_TTL))) {
            return null;
        }
        return join;
    }

    @Override
    public synchronized boolean openJoin(String pcId, String requestId, String opener) {
        Join join = liveJoin(pcId, requestId);
        if (join == null || join.opener() != null) return false;
        joins.put(requestId, join.openedBy(opener));
        return true;
    }

    @Override
    public synchronized Optional<String> revealJoin(String pcId, String requestId, String deviceId) {
        Join join = liveJoin(pcId, requestId);
        if (join == null || !join.deviceId().equals(deviceId) || join.opener() == null || join.revealed()) {
            return Optional.empty();
        }
        joins.put(requestId, join.asRevealed());
        return Optional.of(join.opener());
    }

    @Override
    public synchronized Optional<String> answerJoin(String pcId, String requestId, String opener, boolean approved) {
        Join join = liveJoin(pcId, requestId);
        if (join == null || !opener.equals(join.opener()) || approved && !join.revealed()) return Optional.empty();
        joins.remove(requestId);
        if (approved) approve(pcId, join.deviceId());
        return Optional.of(join.deviceId());
    }

    @Override
    public synchronized Optional<String> dropOpenedJoin(String pcId, String requestId, String opener) {
        Join join = liveJoin(pcId, requestId);
        if (join == null || !opener.equals(join.opener())) return Optional.empty();
        joins.remove(requestId);
        return Optional.of(join.deviceId());
    }

    @Override
    public synchronized void putSealed(String pcId, String deviceId, byte[] blob) {
        if (!isApproved(pcId, deviceId)) return;
        sealed.computeIfAbsent(deviceId, id -> new HashMap<>()).put(pcId, new Sealed(blob.clone(), clock.instant()));
    }

    @Override
    public synchronized List<Map.Entry<String, byte[]>> sealedFor(String uid, String deviceId) {
        Device device = devices.get(deviceId);
        if (device == null || !device.uid().equals(uid)) return List.of();
        Map<String, Sealed> byPc = sealed.get(deviceId);
        if (byPc == null) return List.of();
        return byPc.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .<Map.Entry<String, byte[]>>map(e -> Map.entry(e.getKey(), e.getValue().blob().clone()))
                .toList();
    }

    @Override
    public synchronized boolean ackSealed(String uid, String deviceId, String pcId, byte[] stamp) {
        Device device = devices.get(deviceId);
        if (device == null || !device.uid().equals(uid)) return false;
        Map<String, Sealed> byPc = sealed.get(deviceId);
        Sealed held = byPc == null ? null : byPc.get(pcId);
        if (held == null || !MessageDigest.isEqual(Store.stamp(held.blob()), stamp)) return false;
        byPc.remove(pcId);
        return true;
    }

    @Override
    public synchronized java.util.OptionalLong rekeyGeneration(String pcId) {
        Long generation = rekey.get(pcId);
        return generation == null ? java.util.OptionalLong.empty() : java.util.OptionalLong.of(generation);
    }

    @Override
    public synchronized boolean clearRekeyDue(String pcId, long generation) {
        return rekey.remove(pcId, generation);
    }

    @Override
    public synchronized Optional<JoinRow> joinOf(String uid, String requestId) {
        Join join = joins.get(requestId);
        if (join == null || !join.created().isAfter(clock.instant().minus(JOIN_TTL))) return Optional.empty();
        Device device = devices.get(join.deviceId());
        if (device == null || !device.uid().equals(uid) || !uid.equals(owners.get(join.pcId()))) {
            return Optional.empty();
        }
        return Optional.of(row(join, device));
    }

    @Override
    public synchronized Optional<String> ownerOf(String pcId) {
        return Optional.ofNullable(owners.get(pcId));
    }

    @Override
    public synchronized List<DeviceRow> approvedDevices(String pcId) {
        String owner = owners.get(pcId);
        if (owner == null) return List.of();
        return approvals.getOrDefault(pcId, Set.of()).stream()
                .sorted()
                .map(id -> Map.entry(id, devices.get(id)))
                .filter(e -> e.getValue() != null && e.getValue().uid().equals(owner))
                .map(e -> new DeviceRow(e.getKey(), e.getValue().name(), e.getValue().publicKey().clone(),
                        e.getValue().lastSeen()))
                .toList();
    }

    @Override
    public synchronized List<String> deleteAccount(String uid) {
        List<String> pcIds = releaseOwnedBy(uid);
        accounts.remove(uid);
        List<String> mine =devices.entrySet().stream().filter(e -> e.getValue().uid().equals(uid))
                .map(Map.Entry::getKey).toList();
        mine.forEach(this::forgetDevice);
        return pcIds;
    }

    /** Frees every PC {@code uid} owns and marks it {@code rekey_due}. */
    private List<String> releaseOwnedBy(String uid) {
        List<String> pcIds = owners.entrySet().stream().filter(e -> e.getValue().equals(uid))
                .map(Map.Entry::getKey).toList();
        for (String pcId : pcIds) {
            owners.remove(pcId);
            pcNames.remove(pcId);
            dropPcTies(pcId);
            markRekey(pcId);
        }
        return pcIds;
    }

    @Override
    public synchronized int expire(Instant now) {
        int gone = 0;
        Instant joinCutoff = now.minus(JOIN_TTL);
        int before = joins.size();
        joins.values().removeIf(j -> j.created().isBefore(joinCutoff));
        gone += before - joins.size();
        Instant sealedCutoff = now.minus(SEALED_TTL);
        for (Map<String, Sealed> byPc : sealed.values()) {
            int n = byPc.size();
            byPc.values().removeIf(s -> s.created().isBefore(sealedCutoff));
            gone += n - byPc.size();
        }
        Instant accountCutoff = now.minus(ACCOUNT_TTL);
        List<String> stale = accounts.entrySet().stream().filter(e -> e.getValue().isBefore(accountCutoff))
                .map(Map.Entry::getKey).toList();
        for (String uid : stale) {
            deleteAccount(uid);
            gone++;
        }
        return gone;
    }
}
