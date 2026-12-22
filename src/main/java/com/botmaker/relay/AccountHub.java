// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.auth.DeviceProof;
import com.botmaker.relay.auth.IdTokens;
import com.botmaker.relay.store.Store;
import org.eclipse.jetty.http.HttpHeader;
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
 * answered {@code error} and changes nothing. A socket speaks for a device only once it proved that device's key
 * ({@link DeviceProof}): one challenge at a time, single use, {@link #CHALLENGE_TTL} to answer; a bad proof closes it.
 * Sealed pairings stay stored until the device acks them ({@code pairing-ack}).
 *
 * <p>The store calls run on {@link #STRIPES} store threads of their own, each socket's on one thread, in order, with at
 * most {@link #MAX_IN_FLIGHT} queued per socket; past either bound the message is answered {@code error} with reason
 * {@code busy}. A timer {@link #sweep sweeps} every {@link #SWEEP_EVERY}: a socket not signed in within
 * {@link #AUTH_WAIT}, or whose last token expired {@link #GRACE} ago, is closed.
 *
 * <p>A join is commit then reveal: the joiner's {@code join} carries a commit to a secret salt, the first approver to
 * {@code join-open} it (an approved phone or the PC) sends a nonce the relay forwards to the joiner, and the joiner's
 * {@code join-reveal} salt is forwarded to that opener only. Only the opener's live socket may answer, and
 * {@code approve} only after the reveal; when it closes first, the request goes and the joiner hears
 * {@code join-refused}. The store keeps the commit and the opener, never the salt or the nonce.
 *
 * <p>A phone's {@code approve} or {@code refuse} finds its request in the store ({@link Store#joinOf}, scoped by the
 * uid). The PC control socket's account messages ({@link #fromPc}) land here too,
 * on the PC's store thread; a removal, release or account deletion tells each connected PC it marked to re-key
 * ({@link Pairings#rekeyNow}).
 */
final class AccountHub implements AutoCloseable {

    static final String PATH = "/relay/account";
    static final Duration AUTH_WAIT = Duration.ofSeconds(10);
    static final Duration GRACE = Duration.ofMinutes(5);
    static final Duration SWEEP_EVERY = Duration.ofSeconds(5);
    static final int STRIPES = 4;
    static final int QUEUE = 64;
    static final int MAX_IN_FLIGHT = 4;
    /** Live signed-in sockets per account, at most; one more is closed with 1013. */
    static final int MAX_PER_ACCOUNT = 16;
    static final int OPENS_PER_MINUTE = 30;

    /** How long a device challenge may be answered. */
    static final Duration CHALLENGE_TTL = Duration.ofSeconds(30);
    /** How recent the sign-in must be for {@code delete-account}. */
    static final Duration FRESH_SIGN_IN = Duration.ofMinutes(5);

    /**
     * A device challenge waiting for its proof: for {@code hello-device}, the device id and its stored key; for
     * {@code register-device}, a null id and the key and name to store once proved.
     */
    record PendingProof(DeviceProof.Challenge challenge, String deviceId, byte[] devicePub, String name) {
    }

    private final java.util.concurrent.atomic.AtomicLong provedOrder = new java.util.concurrent.atomic.AtomicLong();

    private final Store store;
    private final Pairings pairings;
    private final IdTokens tokens;
    private final Clock clock;
    private final String trustedProxy;
    private final AccountOrigins origins;
    private final RateLimiter opens;
    private final SendCaps sendCaps = new SendCaps();
    private final StripedWork work = new StripedWork(STRIPES, QUEUE, "relay-account");
    private final ScheduledExecutorService timer;

    // Guarded by this.
    private final Set<AccountSocket> sockets = new HashSet<>();
    private final Map<String, List<AccountSocket>> byUid = new HashMap<>();

    AccountHub(Store store, Pairings pairings, IdTokens tokens, Clock clock, String trustedProxy,
               AccountOrigins origins) {
        this.store = store;
        this.pairings = pairings;
        this.tokens = tokens;
        this.clock = clock;
        this.trustedProxy = trustedProxy;
        this.origins = origins;
        this.opens = new RateLimiter(OPENS_PER_MINUTE, Duration.ofMinutes(1), clock);
        this.timer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-accounts");
            thread.setDaemon(true);
            return thread;
        });
        long every = SWEEP_EVERY.toMillis();
        timer.scheduleAtFixedRate(this::sweep, every, every, TimeUnit.MILLISECONDS);
    }

    /**
     * Maps {@link #PATH}; a page whose {@code Origin} is not one of {@link AccountOrigins} is answered 403, and an
     * address opening more than {@link #OPENS_PER_MINUTE} a minute 429.
     */
    void configure(ServerWebSocketContainer container) {
        container.addMapping(PATH, (request, response, callback) -> {
            if (!origins.allows(request.getHeaders().get(HttpHeader.ORIGIN))) {
                RelayServer.log("account-origin-refused", Map.of());
                Response.writeError(request, response, callback, HttpStatus.FORBIDDEN_403);
                return null;
            }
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

    /** The socket closed; the join requests it opened go, and their joiners hear it (on its store thread). */
    void closed(AccountSocket socket) {
        List<Opened> gone;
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
            gone = takeOpenedBy(socket);
        }
        dropOpenedLater(socket.key, gone);
    }

    /**
     * Closes the sockets not signed in within {@link #AUTH_WAIT} and those whose last token expired {@link #GRACE}
     * ago, and forgets openers of requests past {@link #JOIN_TTL}. Runs on the timer; tests call it after moving the
     * clock.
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
            openers.values().removeIf(o -> now.isAfter(o.at().plus(JOIN_TTL)));
            sendCaps.sweep(now);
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
                    socket.authTime = verified.get().authTime();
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
            case RelayMessage.Join m -> run(socket, "join", () -> join(socket, m.pcId(), RelayMessage.bytes(m.commit())));
            case RelayMessage.JoinOpen m -> run(socket, "join-open", m.requestId(), () -> joinOpen(socket, m));
            case RelayMessage.JoinReveal m -> run(socket, "join-reveal", m.requestId(), () -> joinReveal(socket, m));
            case RelayMessage.Approve m -> run(socket, "approve", m.requestId(),
                    () -> answer(socket, "approve", m.requestId(), RelayMessage.bytes(m.sealed())));
            case RelayMessage.Refuse m -> run(socket, "refuse", m.requestId(),
                    () -> answer(socket, "refuse", m.requestId(), null));
            case RelayMessage.Devices m -> run(socket, "devices", () -> devices(socket));
            case RelayMessage.RemoveDevice m -> run(socket, "remove-device", () -> removeDevice(socket, m.deviceId()));
            case RelayMessage.DeleteAccount m -> run(socket, "delete-account", () -> deleteAccount(socket));
            case RelayMessage.Send m -> run(socket, "send", () -> send(socket, m.pcId(), m.repo()));
            case RelayMessage.Proof m -> run(socket, "device-proof", () -> proof(socket, m));
            case RelayMessage.PairingAck m -> run(socket, "pairing-ack",
                    () -> pairingAck(socket, m.pcId(), m.stamp()));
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
        socket.authTime = verified.get().authTime();
    }

    /** A new device: the key is stored only once the phone proves it holds its private half ({@link #proof}). */
    private void registerDevice(AccountSocket socket, RelayMessage.RegisterDevice m) {
        if (!mayChallenge(socket, "register-device")) return;
        challenge(socket, new PendingProof(DeviceProof.issue(clock.instant()), null, RelayMessage.bytes(m.publicKey()),
                m.name()));
    }

    /** The socket says it is one of the account's devices: it must prove that device's key ({@link #proof}). */
    private void helloDevice(AccountSocket socket, String deviceId) {
        if (!mayChallenge(socket, "hello-device")) return;
        Optional<Store.DeviceRow> device = deviceOf(socket.uid, deviceId);
        if (device.isEmpty()) {
            socket.send(new RelayMessage.AccountError("hello-device", "unknown-device"));
            return;
        }
        challenge(socket, new PendingProof(DeviceProof.issue(clock.instant()), deviceId, device.get().publicKey(),
                null));
    }

    /** False, with the error sent, when the socket already is a device or has a live challenge. */
    private boolean mayChallenge(AccountSocket socket, String of) {
        if (socket.deviceId != null) {
            socket.send(new RelayMessage.AccountError(of, "already"));
            return false;
        }
        PendingProof outstanding = socket.proof;
        if (outstanding != null && !expired(outstanding)) {
            socket.send(new RelayMessage.AccountError(of, "challenge-pending"));
            return false;
        }
        return true;
    }

    private void challenge(AccountSocket socket, PendingProof pending) {
        socket.proof = pending;
        socket.send(new RelayMessage.DeviceChallenge(pending.challenge().ePub(), pending.challenge().nonce()));
    }

    private boolean expired(PendingProof pending) {
        return clock.instant().isAfter(pending.challenge().created().plus(CHALLENGE_TTL));
    }

    /**
     * The answer to the socket's challenge. It is spent whatever happens. A missing, expired or wrong proof closes the
     * socket (1008). A good one makes the socket that device: registered now, or said hello, and then it gets its
     * waiting sealed pairings.
     */
    private void proof(AccountSocket socket, RelayMessage.Proof m) {
        PendingProof pending = socket.proof;
        socket.proof = null;
        String failure = null;
        if (pending == null) {
            failure = "NoChallenge";
        } else if (expired(pending)) {
            failure = "ChallengeExpired";
        } else if (!m.deviceId().equals(pending.deviceId() == null ? "" : pending.deviceId())) {
            failure = "WrongDevice";
        } else if (!pending.challenge().check(pending.devicePub(), m.deviceId(), RelayMessage.bytes(m.mac()))) {
            failure = "BadMac";
        }
        if (failure != null) {
            RelayServer.log("device-proof-failed", Map.of("error", failure));
            socket.close(StatusCode.POLICY_VIOLATION, "Device not proved");
            return;
        }
        String uid = socket.uid;
        if (pending.deviceId() == null) {
            Optional<String> added = store.addDevice(uid, pending.devicePub(), pending.name());
            if (added.isEmpty()) {
                socket.send(new RelayMessage.AccountError("register-device", "too-many-devices"));
                return;
            }
            proved(socket, added.get());
            socket.send(new RelayMessage.Device(added.get()));
            return;
        }
        if (deviceOf(uid, pending.deviceId()).isEmpty()) {          // removed while the challenge was out
            socket.send(new RelayMessage.AccountError("hello-device", "unknown-device"));
            return;
        }
        proved(socket, pending.deviceId());
        sendSealed(socket);
    }

    private void proved(AccountSocket socket, String deviceId) {
        socket.provedSeq = provedOrder.incrementAndGet();
        socket.deviceId = deviceId;
    }

    /** Sends every sealed pairing still waiting for the socket's device; each stays stored until acked. */
    private void sendSealed(AccountSocket socket) {
        for (Map.Entry<String, byte[]> sealed : store.sealedFor(socket.uid, socket.deviceId)) {
            socket.send(new RelayMessage.Pairing(sealed.getKey(), sealed.getValue()));
        }
    }

    /** The proved device stored the PC's pairing named by {@code stamp}: the relay's copy goes, if it is still that one. */
    private void pairingAck(AccountSocket socket, String pcId, String stamp) {
        if (socket.deviceId == null) {
            socket.send(new RelayMessage.AccountError("pairing-ack", "no-device"));
            return;
        }
        store.ackSealed(socket.uid, socket.deviceId, pcId, RelayMessage.bytes(stamp));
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
     * The website sends a catalog bot to one of the account's PCs (no device needed): checked in this order, a repo of
     * the wrong shape ({@code bad-repo}), a PC the account does not own, unknown included ({@code not-yours}), one
     * whose control socket is closed ({@code offline}), the caps ({@code busy}). The PC hears {@code open-bot}; the
     * core checks the bot against the signed catalog and Studio asks before anything is fetched. The repo is not
     * logged.
     */
    private void send(AccountSocket socket, String pcId, String repo) {
        String reason = !SendCaps.isRepo(repo) ? "bad-repo"
                : !store.ownerOf(pcId).map(socket.uid::equals).orElse(false) ? "not-yours"
                : !pairings.online(pcId) ? "offline"
                : !sendCaps.tryTake(socket.uid, pcId, clock.instant()) ? "busy"
                : !pairings.toPc(pcId, new RelayMessage.OpenBot(repo)) ? "offline"   // it went meanwhile
                : null;
        if (reason != null) {
            socket.send(new RelayMessage.AccountError("send", reason));
            return;
        }
        socket.send(new RelayMessage.Sent(pcId));
        RelayServer.log("bot-sent", Map.of("pcId", pcId));
    }

    /**
     * The device asks to join one of the account's PCs:the request goes to the PC and to the account's devices that
     * are connected and approved for it. Another account's PC, an unknown one, and one over the caps are all refused
     * alike.
     */
    private void join(AccountSocket socket, String pcId, byte[] commit) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError("join", "no-device"));
            return;
        }
        Optional<Store.JoinRow> added = store.addJoin(uid, pcId, deviceId, commit);
        if (added.isEmpty()) {
            socket.send(new RelayMessage.AccountError("join", "refused"));
            return;
        }
        Store.JoinRow row = added.get();
        socket.send(new RelayMessage.JoinPending(row.requestId(), row.pcId()));
        RelayMessage.JoinRequest request = new RelayMessage.JoinRequest(row.requestId(), row.pcId(), row.deviceId(),
                row.deviceName(), row.publicKey(), row.commit());
        pairings.toPc(row.pcId(), request);
        for (AccountSocket other : socketsOf(uid)) {
            String otherDevice = other.deviceId;
            if (otherDevice != null && !otherDevice.equals(deviceId) && store.isApproved(row.pcId(), otherDevice)) {
                other.send(request);
            }
        }
        RelayServer.log("join-asked", Map.of("pcId", row.pcId()));
    }

    // ---- commit then reveal. The joiner committed to a salt in its join; the first approver to open the request sends
    // a nonce, which the relay forwards to the joiner; the joiner then reveals its salt, which the relay forwards to
    // that opener only. The relay stores the commit and who opened, never the nonce or the salt. Only the opener's live
    // socket may answer; if it closes first, the request goes and the joiner hears join-refused.

    /** A join request an approver opened: the one live socket (a phone's or the PC's) that may answer it. */
    private record Opened(String requestId, String pcId, String uid, String opener, AccountSocket socket, PcLink link,
                          Instant at) {
        void send(RelayMessage message) {
            if (socket != null) socket.send(message);
            else link.answer(message);
        }
    }

    /** By request id. Guarded by this. */
    private final Map<String, Opened> openers = new HashMap<>();

    /** Entries older than a join request's life are dropped by {@link #sweep}; the store dropped the request. */
    static final Duration JOIN_TTL = Duration.ofMinutes(10);

    /** An approved device of the account opens a join request with its nonce. */
    private void joinOpen(AccountSocket socket, RelayMessage.JoinOpen m) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError("join-open", "no-device", m.requestId()));
            return;
        }
        Optional<Store.JoinRow> found = store.joinOf(uid, m.requestId());
        if (found.isEmpty()) {
            socket.send(new RelayMessage.AccountError("join-open", "unknown-request", m.requestId()));
            return;
        }
        Store.JoinRow row = found.get();
        if (row.deviceId().equals(deviceId)) {
            socket.send(new RelayMessage.AccountError("join-open", "self", m.requestId()));
            return;
        }
        if (!store.isApproved(row.pcId(), deviceId)) {
            socket.send(new RelayMessage.AccountError("join-open", "not-approved", m.requestId()));
            return;
        }
        if (!store.openJoin(row.pcId(), m.requestId(), deviceId)) {
            socket.send(new RelayMessage.AccountError("join-open", "taken", m.requestId()));
            return;
        }
        opened(new Opened(m.requestId(), row.pcId(), uid, deviceId, socket, null, clock.instant()), row.deviceId(),
                m.nonce());
    }

    /** The PC opens a join request of its own with its nonce. */
    private void pcJoinOpen(PcLink link, RelayMessage.JoinOpen m) {
        Optional<String> owner = store.ownerOf(link.pcId);
        Optional<Store.JoinRow> found = owner.flatMap(uid -> store.joinOf(uid, m.requestId()))
                .filter(row -> row.pcId().equals(link.pcId));
        if (found.isEmpty()) {
            link.answer(new RelayMessage.AccountError("join-open", "unknown-request", m.requestId()));
            return;
        }
        if (!store.openJoin(link.pcId, m.requestId(), Store.PC_OPENER)) {
            link.answer(new RelayMessage.AccountError("join-open", "taken", m.requestId()));
            return;
        }
        opened(new Opened(m.requestId(), link.pcId, owner.get(), Store.PC_OPENER, null, link, clock.instant()),
                found.get().deviceId(), m.nonce());
    }

    /**
     * The store marked the request opened by {@code entry}: remember its socket and send the nonce to the joiner's
     * newest socket. If the opener's socket closed meanwhile, the request goes at once.
     */
    private void opened(Opened entry, String joiner, String nonce) {
        boolean live;
        synchronized (this) {
            live = entry.socket() != null ? !entry.socket().gone : !entry.link().closed;
            if (live) openers.put(entry.requestId(), entry);
        }
        if (!live) {
            dropOpened(List.of(entry));
            return;
        }
        AccountSocket to = newestSocket(entry.uid(), joiner);
        if (to != null) to.send(new RelayMessage.JoinNonce(entry.requestId(), nonce));
        RelayServer.log("join-opened", Map.of("pcId", entry.pcId()));
    }

    /** The joiner reveals its salt: forwarded to the opener only, once, and only after the request was opened. */
    private void joinReveal(AccountSocket socket, RelayMessage.JoinReveal m) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError("join-reveal", "no-device", m.requestId()));
            return;
        }
        Optional<Store.JoinRow> found = store.joinOf(uid, m.requestId()).filter(row -> row.deviceId().equals(deviceId));
        if (found.isEmpty()) {
            socket.send(new RelayMessage.AccountError("join-reveal", "unknown-request", m.requestId()));
            return;
        }
        String pcId = found.get().pcId();
        Optional<String> opener = store.revealJoin(pcId, m.requestId(), deviceId);
        if (opener.isEmpty()) {
            socket.send(new RelayMessage.AccountError("join-reveal", "bad-state", m.requestId()));
            return;
        }
        Opened entry;
        synchronized (this) {
            entry = openers.get(m.requestId());
        }
        if (entry == null || !entry.opener().equals(opener.get())) {
            // Its opener is gone (or opened before a relay restart): nobody can answer it any more.
            dropOpened(List.of(new Opened(m.requestId(), pcId, uid, opener.get(), null, null, clock.instant())));
            return;
        }
        entry.send(new RelayMessage.JoinReveal(m.requestId(), m.salt()));
        RelayServer.log("join-revealed", Map.of("pcId", pcId));
    }

    /** The live opener of the request, if any. */
    private synchronized Opened openerOf(String requestId) {
        return openers.get(requestId);
    }

    private synchronized void forgetOpener(String requestId) {
        openers.remove(requestId);
    }

    /** Deletes each request its opener left, and tells each joiner (if connected) {@code join-refused}. */
    private void dropOpened(List<Opened> gone) {
        for (Opened o : gone) {
            Optional<String> joiner = store.dropOpenedJoin(o.pcId(), o.requestId(), o.opener());
            if (joiner.isEmpty()) continue;              // answered or expired meanwhile
            tellRefused(o.uid(), o.pcId(), joiner.get());
            RelayServer.log("join-opener-gone", Map.of("pcId", o.pcId()));
        }
    }

    /** Runs {@link #dropOpened} on a store thread; called when an opener's socket closed. */
    private void dropOpenedLater(String key, List<Opened> gone) {
        if (gone.isEmpty()) return;
        boolean queued = work.submit(key, () -> {
            try {
                dropOpened(gone);
            } catch (RuntimeException e) {
                RelayServer.log("join-drop-failed", Map.of("error", e.getClass().getSimpleName()));
            }
        });
        if (!queued) RelayServer.log("join-drop-refused", Map.of("reason", "store queue full"));
    }

    /** Removes and returns the requests the closing socket opened. */
    private List<Opened> takeOpenedBy(Object closing) {
        List<Opened> gone = new ArrayList<>();
        var it = openers.values().iterator();
        while (it.hasNext()) {
            Opened o = it.next();
            if (o.socket() == closing || o.link() == closing) {
                gone.add(o);
                it.remove();
            }
        }
        return gone;
    }

    /** The PC's control socket closed: the requests it opened go, and their joiners hear it. */
    void pcClosed(PcLink link) {
        link.closed = true;
        List<Opened> gone;
        synchronized (this) {
            gone = takeOpenedBy(link);
        }
        dropOpenedLater("pc-" + link.pcId, gone);
    }

    /**
     * An approved device answers a join request of its own account that it opened: {@code sealed} non-null approves
     * (only after the joiner's reveal; the requester is approved and gets the pairing, now if connected, else on its
     * next {@code hello-device}), null refuses (the requester hears it if connected).
     */
    private void answer(AccountSocket socket, String of, String requestId, byte[] sealed) {
        String uid = socket.uid;
        String deviceId = socket.deviceId;
        if (deviceId == null) {
            socket.send(new RelayMessage.AccountError(of, "no-device", requestId));
            return;
        }
        Optional<Store.JoinRow> found = store.joinOf(uid, requestId);
        if (found.isEmpty()) {
            socket.send(new RelayMessage.AccountError(of, "unknown-request", requestId));
            return;
        }
        Store.JoinRow request = found.get();
        if (request.deviceId().equals(deviceId)) {
            socket.send(new RelayMessage.AccountError(of, "self", requestId));
            return;
        }
        if (!store.isApproved(request.pcId(), deviceId)) {
            socket.send(new RelayMessage.AccountError(of, "not-approved", requestId));
            return;
        }
        Opened opener = openerOf(requestId);
        if (opener == null || opener.socket() != socket) {
            socket.send(new RelayMessage.AccountError(of, "not-opener", requestId));
            return;
        }
        if (sealed != null && !request.revealed()) {
            socket.send(new RelayMessage.AccountError(of, "bad-state", requestId));
            return;
        }
        // The approver holds the pairing the PC is about to drop; the request stays, to answer after the re-key.
        if (store.rekeyDue(request.pcId())) {
            socket.send(new RelayMessage.AccountError(of, "rekey-due", requestId));
            return;
        }
        Optional<String> answered = store.answerJoin(request.pcId(), requestId, deviceId, sealed != null);
        if (answered.isEmpty()) {
            socket.send(new RelayMessage.AccountError(of, "expired", requestId));
            return;
        }
        forgetOpener(requestId);
        joinAnswered(uid, request.pcId(), answered.get(), sealed);
    }

    /**
     * A join request of {@code uid}'s device {@code requester} was answered (by a phone or the PC): {@code sealed}
     * non-null approved it (stored, and sent to the requester now if connected), null refused it (the requester hears
     * it if connected).
     */
    private void joinAnswered(String uid, String pcId, String requester, byte[] sealed) {
        if (sealed != null) {
            store.putSealed(pcId, requester, sealed);
            deliverSealed(uid, requester);
            RelayServer.log("join-approved", Map.of("pcId", pcId));
        } else {
            tellRefused(uid, pcId, requester);
            RelayServer.log("join-refused", Map.of("pcId", pcId));
        }
    }

    /** Tells each connected socket of {@code uid}'s device {@code requester} that its join of the PC was refused. */
    private void tellRefused(String uid, String pcId, String requester) {
        for (AccountSocket other : socketsOf(uid)) {
            if (requester.equals(other.deviceId)) other.send(new RelayMessage.JoinRefused(pcId));
        }
    }

    // ---- the PC control socket's account messages. They run on the PC's store thread (Pairings), in the order the
    // PC sent them; each acts on the PC's own pcId only, and an account comes only from a verified ID token.

    /**
     * A {@code claim}, {@code release}, {@code join-open}, {@code approve}, {@code refuse} or {@code device-approved}
     * from the PC.
     */
    void fromPc(PcLink link, RelayMessage message) {
        switch (message) {
            case RelayMessage.Claim m -> pcClaim(link, m);
            case RelayMessage.JoinOpen m -> pcJoinOpen(link, m);
            case RelayMessage.Release m -> pcRelease(link);
            case RelayMessage.Approve m -> pcAnswer(link, m.requestId(), RelayMessage.bytes(m.sealed()));
            case RelayMessage.Refuse m -> pcAnswer(link, m.requestId(), null);
            case RelayMessage.DeviceApproved m -> pcDeviceApproved(link, m);
            default -> {
            }
        }
    }

    /** The signed-in account of the token becomes the PC's owner, unless another account owns it. */
    private void pcClaim(PcLink link, RelayMessage.Claim m) {
        Optional<IdTokens.Verified> verified = tokens.verify(m.idToken());
        if (verified.isEmpty()) {
            RelayServer.log("pc-claim-refused", Map.of("pcId", link.pcId, "reason", "bad-token"));
            link.answer(new RelayMessage.ClaimRefused("bad-token"));
            return;
        }
        if (!store.claimPc(link.pcId, verified.get().uid(), m.name())) {
            RelayServer.log("pc-claim-refused", Map.of("pcId", link.pcId, "reason", "owned"));
            link.answer(new RelayMessage.ClaimRefused("owned"));
            return;
        }
        RelayServer.log("pc-claimed", Map.of("pcId", link.pcId));
        link.answer(new RelayMessage.Claimed());
        tellPcs(verified.get().uid());
    }

    /**
     * The account's PCs changed: each of its live sockets gets the list as if it had asked, so a phone shows a PC as
     * soon as Studio signs in. On the socket's own thread, so no older list comes after a newer one.
     */
    private void tellPcs(String uid) {
        for (AccountSocket socket : socketsOf(uid)) run(socket, "pcs", () -> pcs(socket));
    }

    /**
     * The PC leaves its owner's account: no owner, approvals, requests or sealed pairings remain, and it must re-key
     * (the account's phones still hold its pairing).
     */
    private void pcRelease(PcLink link) {
        Optional<String> owner = store.ownerOf(link.pcId);
        if (owner.isEmpty()) return;
        store.releasePc(link.pcId, owner.get());
        RelayServer.log("pc-released", Map.of("pcId", link.pcId));
        pairings.rekeyNow(link.pcId);
        tellPcs(owner.get());
    }

    /**
     * The PC answers a join request of its own (scoped by its pcId in the store) that it opened; approving needs the
     * joiner's reveal. Ignored while it must re-key: the pairing it sealed is the one it is about to drop; the request
     * stays, to be answered after {@code rekeyed}.
     */
    private void pcAnswer(PcLink link, String requestId, byte[] sealed) {
        if (store.rekeyDue(link.pcId)) {
            RelayServer.log("pc-answer-refused", Map.of("pcId", link.pcId, "reason", "rekey-due"));
            return;
        }
        Opened opener = openerOf(requestId);
        if (opener == null || opener.link() != link) {
            RelayServer.log("pc-answer-refused", Map.of("pcId", link.pcId, "reason", "not-opener"));
            return;
        }
        Optional<String> owner = store.ownerOf(link.pcId);
        Optional<String> requester = owner.isEmpty() ? Optional.empty()
                : store.answerJoin(link.pcId, requestId, Store.PC_OPENER, sealed != null);
        if (requester.isEmpty()) {
            boolean early = sealed != null && owner.flatMap(uid -> store.joinOf(uid, requestId))
                    .map(row -> !row.revealed()).orElse(false);
            RelayServer.log("pc-answer-refused", Map.of("pcId", link.pcId,
                    "reason", early ? "bad-state" : "unknown-request"));
            return;
        }
        forgetOpener(requestId);
        joinAnswered(owner.get(), link.pcId, requester.get(), sealed);
    }

    /**
     * A QR-paired phone of the PC's owner proved (over its pipe) that it holds the pairing: recorded only when the
     * token's account owns both the PC and the device, and the PC is not due to re-key.
     */
    private void pcDeviceApproved(PcLink link, RelayMessage.DeviceApproved m) {
        String refused = null;
        Optional<IdTokens.Verified> verified = tokens.verify(m.idToken());
        if (verified.isEmpty()) {
            refused = "bad-token";
        } else if (store.rekeyDue(link.pcId)) {
            refused = "rekey-due";
        } else {
            String uid = verified.get().uid();
            if (!store.ownerOf(link.pcId).map(uid::equals).orElse(false) || !owns(uid, m.deviceId())) {
                refused = "not-owner";
            }
        }
        if (refused != null) {
            RelayServer.log("pc-device-approval-refused", Map.of("pcId", link.pcId, "reason", refused));
            return;
        }
        store.approve(link.pcId, m.deviceId());
        RelayServer.log("pc-device-approved", Map.of("pcId", link.pcId));
    }

    /** The PC re-keyed: each listed device of its owner gets its new sealed pairing, now if connected. */
    void deliverRekeyed(String pcId, List<String> deviceIds) {
        Optional<String> owner = store.ownerOf(pcId);
        if (owner.isEmpty()) return;
        for (String deviceId : deviceIds) deliverSealed(owner.get(), deviceId);
    }

    /**
     * Sends the device's waiting sealed pairings to its newest proved socket, if any. They stay stored until acked,
     * and are sent again on its next {@code hello-device}.
     */
    private void deliverSealed(String uid, String deviceId) {
        AccountSocket newest = newestSocket(uid, deviceId);
        if (newest != null) sendSealed(newest);
    }

    /** The device's newest proved socket, or null when it has none. */
    private AccountSocket newestSocket(String uid, String deviceId) {
        AccountSocket newest = null;
        for (AccountSocket other : socketsOf(uid)) {
            if (deviceId.equals(other.deviceId) && (newest == null || other.provedSeq > newest.provedSeq)) {
                newest = other;
            }
        }
        return newest;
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
     * A signed-in socket removes one of its account's devices (itself too, if it is one): the store drops it and marks
     * its PCs for re-keying, and its account sockets close at once. The socket need not be a device (Studio on the PC
     * signs in without one): the token's uid scopes the removal either way, and the account could register a device
     * to remove anyway, so this gives no new power.
     */
    private void removeDevice(AccountSocket socket, String target) {
        String uid = socket.uid;
        if (!owns(uid, target)) {
            socket.send(new RelayMessage.AccountError("remove-device", "unknown-device"));
            return;
        }
        List<String> rekey = store.removeDevice(uid, target);
        for (AccountSocket other : socketsOf(uid)) {
            if (target.equals(other.deviceId)) other.close(StatusCode.NORMAL, "Device removed");
        }
        for (String pcId : rekey) pairings.rekeyNow(pcId);
        if (!target.equals(socket.deviceId)) socket.send(deviceList(uid));
        RelayServer.log("device-removed", Map.of("rekeyPcs", rekey.size()));
    }

    /**
     * The account goes, with everything the relay keeps for it; every socket of it closes. Only after a fresh sign-in:
     * the socket's last token must say the user signed in within {@link #FRESH_SIGN_IN}.
     */
    private void deleteAccount(AccountSocket socket) {
        String uid = socket.uid;
        Instant signedIn = socket.authTime;
        if (signedIn == null || clock.instant().isAfter(signedIn.plus(FRESH_SIGN_IN))) {
            socket.send(new RelayMessage.AccountError("delete-account", "sign-in-again"));
            return;
        }
        List<String> released = store.deleteAccount(uid);
        for (AccountSocket other : socketsOf(uid)) other.close(StatusCode.NORMAL, "Account deleted");
        for (String pcId : released) pairings.rekeyNow(pcId);
        socket.close(StatusCode.NORMAL, "Account deleted");
        RelayServer.log("account-deleted", Map.of("releasedPcs", released.size()));
    }

    // ---- helpers

    /** True when {@code deviceId} is one of {@code uid}'s devices. */
    private boolean owns(String uid, String deviceId) {
        return deviceOf(uid, deviceId).isPresent();
    }

    /** {@code uid}'s device {@code deviceId}, if it is one of theirs. */
    private Optional<Store.DeviceRow> deviceOf(String uid, String deviceId) {
        return store.devicesOf(uid).stream().filter(d -> d.deviceId().equals(deviceId)).findFirst();
    }

    private synchronized List<AccountSocket> socketsOf(String uid) {
        return List.copyOf(byUid.getOrDefault(uid, List.of()));
    }

    /**
     * Runs {@code task} on the socket's store thread. Past {@link #MAX_IN_FLIGHT} queued for the socket, or a full
     * queue, it is answered {@code error} {@code busy}; a store failure is answered {@code error} {@code failed}.
     */
    private void run(AccountSocket socket, String of, Runnable task) {
        run(socket, of, null, task);
    }

    /** As {@link #run(AccountSocket, String, Runnable)}; its errors name {@code requestId} when not null. */
    private void run(AccountSocket socket, String of, String requestId, Runnable task) {
        if (socket.inFlight.incrementAndGet() > MAX_IN_FLIGHT) {
            socket.inFlight.decrementAndGet();
            socket.send(new RelayMessage.AccountError(of, "busy", requestId));
            return;
        }
        boolean queued = work.submit(socket.key, () -> {
            try {
                if (socket.uid == null && !"auth".equals(of)) return;   // its auth failed: the socket is closing
                task.run();
            } catch (RuntimeException e) {
                RelayServer.log("account-failed", Map.of("of", of, "error", e.getClass().getSimpleName()));
                socket.send(new RelayMessage.AccountError(of, "failed", requestId));
            } finally {
                socket.inFlight.decrementAndGet();
            }
        });
        if (!queued) {
            socket.inFlight.decrementAndGet();
            RelayServer.log("account-refused", Map.of("of", of, "reason", "store queue full"));
            socket.send(new RelayMessage.AccountError(of, "busy", requestId));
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
