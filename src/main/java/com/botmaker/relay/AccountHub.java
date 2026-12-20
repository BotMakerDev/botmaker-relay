// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.auth.IdTokens;
import com.botmaker.relay.store.Store;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.eclipse.jetty.websocket.server.ServerWebSocketContainer;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The live account sockets ({@link AccountSocket}), by {@code uid} and device, and what they ask for. Only routed when
 * the relay has a Firebase project id. Every store call is scoped by the uid the socket's verified token gave, and
 * every device id a message names is checked to be that uid's before it is used; anything of another account is
 * answered {@code error} and changes nothing.
 *
 * <p>The store calls run on {@link #STRIPES} store threads of their own, each socket's on one thread, in order, with at
 * most {@link #MAX_IN_FLIGHT} queued per socket; past either bound the message is answered {@code error} with reason
 * {@code busy}. A timer {@link #sweep sweeps} every {@link #SWEEP_EVERY}: a socket not signed in within
 * {@link #AUTH_WAIT}, or whose last token expired {@link #GRACE} ago, is closed.
 *
 * <p>The join requests the relay fanned out are kept here too ({@link #pending}), so a phone's {@code approve} or
 * {@code refuse} finds the request's PC; a relay restart forgets them, and such an answer is refused as expired.
 */
final class AccountHub implements AutoCloseable {

    static final String PATH = "/relay/account";
    static final Duration AUTH_WAIT = Duration.ofSeconds(10);
    static final Duration GRACE = Duration.ofMinutes(5);
    static final Duration JOIN_TTL = Duration.ofMinutes(10);
    static final Duration SWEEP_EVERY = Duration.ofSeconds(5);
    static final int STRIPES = 4;
    static final int QUEUE = 64;
    static final int MAX_IN_FLIGHT = 4;
    /** Live signed-in sockets per account, at most; one more is closed with 1013. */
    static final int MAX_PER_ACCOUNT = 16;
    static final int OPENS_PER_MINUTE = 30;

    /** A join request this relay told the account about: whose it is, for which PC, from which device. */
    private record Pending(String uid, String pcId, String deviceId, Instant created) {
    }

    private final Store store;
    private final Pairings pairings;
    private final IdTokens tokens;
    private final Clock clock;
    private final String trustedProxy;
    private final RateLimiter opens;
    private final StripedWork work = new StripedWork(STRIPES, QUEUE, "relay-account");
    private final ScheduledExecutorService timer;

    // Guarded by this.
    private final Set<AccountSocket> sockets = new HashSet<>();
    private final Map<String, List<AccountSocket>> byUid = new HashMap<>();
    private final Map<String, Pending> pending = new HashMap<>();

    AccountHub(Store store, Pairings pairings, IdTokens tokens, Clock clock, String trustedProxy) {
        this.store = store;
        this.pairings = pairings;
        this.tokens = tokens;
        this.clock = clock;
        this.trustedProxy = trustedProxy;
        this.opens = new RateLimiter(OPENS_PER_MINUTE, Duration.ofMinutes(1), clock);
        this.timer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-accounts");
            thread.setDaemon(true);
            return thread;
        });
        long every = SWEEP_EVERY.toMillis();
        timer.scheduleAtFixedRate(this::sweep, every, every, TimeUnit.MILLISECONDS);
    }

    /** Maps {@link #PATH}; an address opening more than {@link #OPENS_PER_MINUTE} a minute is answered 429. */
    void configure(ServerWebSocketContainer container) {
        container.addMapping(PATH, (request, response, callback) -> {
            if (!opens.tryAcquire(ClientIp.of(request, trustedProxy))) {
                Response.writeError(request, response, callback, HttpStatus.TOO_MANY_REQUESTS_429);
                return null;
            }
            return new AccountSocket(this, clock.instant());
        });
    }

    // ---- socket life

    synchronized void opened(AccountSocket socket) {
        sockets.add(socket);
    }

    void closed(AccountSocket socket) {
        synchronized (this) {
            socket.gone = true;
            sockets.remove(socket);
            String uid = socket.uid;
            if (uid != null) {
                List<AccountSocket> mine = byUid.get(uid);
                if (mine != null) {
                    mine.remove(socket);
                    if (mine.isEmpty()) byUid.remove(uid);
                }
            }
        }
    }

    /**
     * Closes the sockets not signed in within {@link #AUTH_WAIT} and those whose last token expired {@link #GRACE}
     * ago, and forgets the join requests older than {@link #JOIN_TTL}. Runs on the timer; tests call it after moving
     * the clock.
     */
    void sweep() {
        Instant now = clock.instant();
        List<AccountSocket> late = new ArrayList<>();
        List<AccountSocket> expired = new ArrayList<>();
        synchronized (this) {
            for (AccountSocket socket : sockets) {
                if (socket.uid == null) {
                    if (!now.isBefore(socket.opened.plus(AUTH_WAIT))) late.add(socket);
                } else if (now.isAfter(socket.expires.plus(GRACE))) {
                    expired.add(socket);
                }
            }
            Instant cutoff = now.minus(JOIN_TTL);
            pending.values().removeIf(p -> p.created().isBefore(cutoff));
        }
        for (AccountSocket socket : late) socket.close(StatusCode.POLICY_VIOLATION, "Not signed in in time");
        for (AccountSocket socket : expired) socket.close(StatusCode.POLICY_VIOLATION, "Token expired");
        if (!expired.isEmpty()) RelayServer.log("account-token-expired", Map.of("sockets", expired.size()));
    }

    // ---- messages

    /** The first message: checks the token off the socket thread (a key fetch may wait), then signs the socket in. */
    void auth(AccountSocket socket, String idToken) {
        run(socket, "auth", () -> {
            Optional<IdTokens.Verified> verified = tokens.verify(idToken);
            if (verified.isEmpty()) {
                RelayServer.log("account-auth-refused", Map.of());
                socket.close(StatusCode.POLICY_VIOLATION, "Not signed in");
                return;
            }
            String uid = verified.get().uid();
            boolean full;
            synchronized (this) {
                if (socket.gone) return;
                List<AccountSocket> mine = byUid.computeIfAbsent(uid, u -> new ArrayList<>());
                full = mine.size() >= MAX_PER_ACCOUNT;
                if (!full) {
                    socket.expires = verified.get().expires();
                    socket.uid = uid;
                    mine.add(socket);
                } else if (mine.isEmpty()) {
                    byUid.remove(uid);
                }
            }
            if (full) {
                RelayServer.log("account-refused", Map.of("reason", "too many sockets"));
                socket.close(StatusCode.TRY_AGAIN_LATER, "Too many sockets");
                return;
            }
            store.touchAccount(uid);
        });
    }

    /** Any message after {@code auth}. */
    void handle(AccountSocket socket, RelayMessage message) {
        switch (message) {
            case RelayMessage.Token m -> run(socket, "token", () -> token(socket, m.idToken()));
            case RelayMessage.RegisterDevice m -> run(socket, "register-device", () -> registerDevice(socket, m));
            case RelayMessage.HelloDevice m -> run(socket, "hello-device", () -> helloDevice(socket, m.deviceId()));
            case RelayMessage.Pcs m -> run(socket, "pcs", () -> pcs(socket));
            case RelayMessage.Join m -> run(socket, "join", () -> join(socket, m.pcId()));
            case RelayMessage.Approve m -> run(socket, "approve",
                    () -> answer(socket, "approve", m.requestId(), RelayMessage.bytes(m.sealed())));
            case RelayMessage.Refuse m -> run(socket, "refuse", () -> answer(socket, "refuse", m.requestId(), null));
            case RelayMessage.Devices m -> run(socket, "devices", () -> devices(socket));
            case RelayMessage.RemoveDevice m -> run(socket, "remove-device", () -> removeDevice(socket, m.deviceId()));
            case RelayMessage.DeleteAccount m -> run(socket, "delete-account", () -> deleteAccount(socket));
            case null, default -> socket.send(new RelayMessage.AccountError("message", "invalid"));
        }
    }

    /** A fresh token: it must prove the same account; its expiry replaces the held one. */
    private void token(AccountSocket socket, String idToken) {
        Optional<IdTokens.Verified> verified = tokens.verify(idToken);
        if (verified.isEmpty() || !verified.get().uid().equals(socket.uid)) {
            RelayServer.log("account-token-refused", Map.of());
            socket.close(StatusCode.POLICY_VIOLATION, "Not signed in");
            return;
        }
        socket.expires = verified.get().expires();
    }

    private void registerDevice(AccountSocket socket, RelayMessage.RegisterDevice m) {
        if (socket.deviceId != null) {
            socket.send(new RelayMessage.AccountError("register-device", "already"));
            return;
        }
        String deviceId = store.addDevice(socket.uid, RelayMessage.bytes(m.publicKey()), m.name());
        socket.deviceId = deviceId;
        socket.send(new RelayMessage.Device(deviceId));
    }

    /** The socket is one of the account's devices: it gets the sealed pairings waiting for it. */
    private void helloDevice(AccountSocket socket, String deviceId) {
        if (socket.deviceId != null && !socket.deviceId.equals(deviceId)) {
            socket.send(new RelayMessage.AccountError("hello-device", "already"));
            return;
        }
        if (!owns(socket.uid, deviceId)) {
            socket.send(new RelayMessage.AccountError("hello-device", "unknown-device"));
            return;
        }
        socket.deviceId = deviceId;
        for (Map.Entry<String, byte[]> sealed : store.takeSealed(socket.uid, deviceId)) {
            socket.send(new RelayMessage.Pairing(sealed.getKey(), sealed.getValue()));
        }
    }

    private void pcs(AccountSocket socket) {
        List<RelayMessage.PcList.Entry> list = new ArrayList<>();
        for (Store.PcRow row : store.pcsOf(socket.uid, socket.deviceId)) {
            list.add(new RelayMessage.PcList.Entry(row.pcId(), row.name() == null ? "" : row.name(),
                    pairings.online(row.pcId()), row.approved()));
        }
        socket.send(new RelayMessage.PcList(list));
    }

    /**
     * The device asks to join one of the account's PCs: the request goes to the PC and to the account's devices that
     * are connected and approved for it. Another account's PC, an unknown one, and one over the caps are all refused
     * alike.
     */
    private void join(AccountSocket socket, String pcId) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError("join", "no-device"));
            return;
        }
        Optional<Store.JoinRow> added = store.addJoin(uid, pcId, deviceId);
        if (added.isEmpty()) {
            socket.send(new RelayMessage.AccountError("join", "refused"));
            return;
        }
        Store.JoinRow row = added.get();
        synchronized (this) {
            pending.putIfAbsent(row.requestId(), new Pending(uid, row.pcId(), row.deviceId(), clock.instant()));
        }
        socket.send(new RelayMessage.JoinPending(row.requestId(), row.pcId()));
        RelayMessage.JoinRequest request = new RelayMessage.JoinRequest(row.requestId(), row.pcId(), row.deviceId(),
                row.deviceName(), row.publicKey());
        pairings.toPc(row.pcId(), request);
        for (AccountSocket other : socketsOf(uid)) {
            String otherDevice = other.deviceId;
            if (otherDevice != null && !otherDevice.equals(deviceId) && store.isApproved(row.pcId(), otherDevice)) {
                other.send(request);
            }
        }
        RelayServer.log("join-asked", Map.of("pcId", row.pcId()));
    }

    /**
     * An approved device answers a join request of its own account: {@code sealed} non-null approves (the requester
     * is approved and gets the pairing, now if connected, else on its next {@code hello-device}), null refuses (the
     * requester hears it if connected).
     */
    private void answer(AccountSocket socket, String of, String requestId, byte[] sealed) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError(of, "no-device"));
            return;
        }
        Pending request;
        synchronized (this) {
            request = pending.get(requestId);
        }
        if (request == null || !request.uid().equals(uid)) {
            socket.send(new RelayMessage.AccountError(of, "unknown-request"));
            return;
        }
        if (!store.isApproved(request.pcId(), deviceId)) {
            socket.send(new RelayMessage.AccountError(of, "not-approved"));
            return;
        }
        boolean answered = store.answerJoin(request.pcId(), requestId, sealed != null);
        synchronized (this) {
            pending.remove(requestId, request);
        }
        if (!answered) {
            socket.send(new RelayMessage.AccountError(of, "expired"));
            return;
        }
        if (sealed != null) {
            store.putSealed(request.pcId(), request.deviceId(), sealed);
            deliverSealed(uid, request.deviceId());
            RelayServer.log("join-approved", Map.of("pcId", request.pcId()));
        } else {
            for (AccountSocket other : socketsOf(uid)) {
                if (request.deviceId().equals(other.deviceId)) other.send(new RelayMessage.JoinRefused(request.pcId()));
            }
            RelayServer.log("join-refused", Map.of("pcId", request.pcId()));
        }
    }

    /** Hands the device's waiting sealed pairings to one of its live sockets, if any; else they wait in the store. */
    private void deliverSealed(String uid, String deviceId) {
        for (AccountSocket other : socketsOf(uid)) {
            if (deviceId.equals(other.deviceId)) {
                for (Map.Entry<String, byte[]> sealed : store.takeSealed(uid, deviceId)) {
                    other.send(new RelayMessage.Pairing(sealed.getKey(), sealed.getValue()));
                }
                return;
            }
        }
    }

    private void devices(AccountSocket socket) {
        socket.send(deviceList(socket.uid));
    }

    private RelayMessage.DeviceList deviceList(String uid) {
        List<RelayMessage.DeviceList.Entry> list = new ArrayList<>();
        for (Store.DeviceRow row : store.devicesOf(uid)) {
            list.add(new RelayMessage.DeviceList.Entry(row.deviceId(), row.name(), row.lastSeen()));
        }
        return new RelayMessage.DeviceList(list);
    }

    /**
     * One of the account's devices removes one of the account's devices (itself too): the store drops it and marks its
     * PCs for re-keying, and its account sockets close at once.
     */
    private void removeDevice(AccountSocket socket, String target) {
        String uid = socket.uid;
        if (socket.deviceId == null) {
            socket.send(new RelayMessage.AccountError("remove-device", "no-device"));
            return;
        }
        if (!owns(uid, target)) {
            socket.send(new RelayMessage.AccountError("remove-device", "unknown-device"));
            return;
        }
        List<String> rekey = store.removeDevice(uid, target);
        synchronized (this) {
            pending.values().removeIf(p -> p.uid().equals(uid) && p.deviceId().equals(target));
        }
        for (AccountSocket other : socketsOf(uid)) {
            if (target.equals(other.deviceId)) other.close(StatusCode.NORMAL, "Device removed");
        }
        if (!target.equals(socket.deviceId)) socket.send(deviceList(uid));
        RelayServer.log("device-removed", Map.of("rekeyPcs", rekey.size()));
    }

    /** The account goes, with everything the relay keeps for it; every socket of it closes. */
    private void deleteAccount(AccountSocket socket) {
        String uid = socket.uid;
        List<String> released = store.deleteAccount(uid);
        synchronized (this) {
            pending.values().removeIf(p -> p.uid().equals(uid));
        }
        for (AccountSocket other : socketsOf(uid)) other.close(StatusCode.NORMAL, "Account deleted");
        socket.close(StatusCode.NORMAL, "Account deleted");
        RelayServer.log("account-deleted", Map.of("releasedPcs", released.size()));
    }

    // ---- helpers

    /** True when {@code deviceId} is one of {@code uid}'s devices. */
    private boolean owns(String uid, String deviceId) {
        return store.devicesOf(uid).stream().anyMatch(d -> d.deviceId().equals(deviceId));
    }

    private synchronized List<AccountSocket> socketsOf(String uid) {
        return List.copyOf(byUid.getOrDefault(uid, List.of()));
    }

    /**
     * Runs {@code task} on the socket's store thread. Past {@link #MAX_IN_FLIGHT} queued for the socket, or a full
     * queue, it is answered {@code error} {@code busy}; a store failure is answered {@code error} {@code failed}.
     */
    private void run(AccountSocket socket, String of, Runnable task) {
        if (socket.inFlight.incrementAndGet() > MAX_IN_FLIGHT) {
            socket.inFlight.decrementAndGet();
            socket.send(new RelayMessage.AccountError(of, "busy"));
            return;
        }
        boolean queued = work.submit(socket.key, () -> {
            try {
                if (socket.uid == null && !"auth".equals(of)) return;   // its auth failed: the socket is closing
                task.run();
            } catch (RuntimeException e) {
                RelayServer.log("account-failed", Map.of("of", of, "error", e.getClass().getSimpleName()));
                socket.send(new RelayMessage.AccountError(of, "failed"));
            } finally {
                socket.inFlight.decrementAndGet();
            }
        });
        if (!queued) {
            socket.inFlight.decrementAndGet();
            RelayServer.log("account-refused", Map.of("of", of, "reason", "store queue full"));
            socket.send(new RelayMessage.AccountError(of, "busy"));
        }
    }

    /** Waits until every store call asked for before this one has run; for tests. */
    void flush() throws InterruptedException {
        work.flush();
    }

    @Override
    public void close() {
        timer.shutdownNow();
        work.close();
    }
}
