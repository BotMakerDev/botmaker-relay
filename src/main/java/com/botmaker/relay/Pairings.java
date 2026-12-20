// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.Store;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.eclipse.jetty.websocket.server.ServerWebSocketContainer;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Who is connected to whom. Each {@code pcId} has at most one {@link PcLink} (its control socket) and up to
 * {@link #MAX_PHONES} {@link PhoneSocket}s; each phone gets a {@code connId} (128 random bits) and is held until the PC
 * opens the {@link DataSocket} for it, or {@link Timing#dataWait} passes. Once the data socket is open the PC has
 * {@link Timing#pairWait} to confirm the phone ({@code paired}); a phone it never confirms is closed and counted as a
 * refusal, so sockets that only ping cannot hold a PC's slots.
 *
 * <p>Every socket's texts are capped at {@link #MAX_TEXT} bytes and {@link MessageRate}; the database calls sockets
 * cause run on one store thread with a bounded queue.
 *
 * <p>It also holds the bandwidth caps: each {@link DataSocket} has its own bucket for what the PC sends to its phone,
 * and one shared bucket covers them all. A phone arriving while the shared one carried 90 % of its cap over the
 * last two seconds is told {@code busy}; pairs that exist are never cut.
 *
 * <p>Every change to who is paired happens under this object's lock; sending and closing happen after it is
 * released, since a close can call back into here from another socket's thread.
 */
final class Pairings implements AutoCloseable {

    static final int MAX_PHONES = 4;
    static final int MAX_MESSAGE = 4 * 1024 * 1024;
    /** A text frame's cap on every socket: relay messages are small (the largest, a push token, is 4096 characters). */
    static final int MAX_TEXT = 8 * 1024;
    /** Droppable database calls (seen, register-push) queued in all; past this many, one is dropped and logged. */
    static final int STORE_QUEUE = 256;
    /** Droppable database calls queued for one PC and its phones, at most. */
    static final int STORE_PER_PC = 16;
    /**
     * The store thread's queue, a hard bound: {@link #STORE_QUEUE} droppable calls, one drain of the revocations and
     * room for {@link #flushStore}. Revocations wait in a map of one entry per PC, not in it.
     */
    static final int STORE_SLOTS = STORE_QUEUE + 8;
    /** A revocation (forget-push, unregister-push) the database failed is tried again this long after. */
    static final Duration REVOKE_RETRY = Duration.ofSeconds(30);
    /** Revocation stamps kept for queued registers, and PCs' forget intervals kept, before old ones are swept. */
    static final int STAMPS_KEPT = 2 * STORE_QUEUE;
    static final int FORGETS_KEPT = 1024;
    static final int PHONES_PER_MINUTE = 30;
    static final int MAX_PUSH_TARGETS = 10;
    static final int MAX_PUSH_TOKEN = 4096;
    static final int REFUSALS = 5;
    static final Duration REFUSAL_BLOCK = Duration.ofMinutes(10);

    private static final String PC = "/relay/pc";
    private static final String PHONE = "/relay/phone/";
    private static final Pattern ID = Pattern.compile("[a-z2-7]{26}");
    private static final String BEARER = "Bearer ";

    /**
     * The relay's clocks.
     *
     * @param dataWait  how long a phone waits for the PC's data socket (10 s)
     * @param idle      how long a socket may stay silent before it is closed; a ping counts (120 s)
     * @param seenEvery how often a connected PC is marked seen, so the 90-day cleanup keeps it (1 h)
     * @param pairWait  how long a phone whose data socket is open may stay without the PC's {@code paired} (20 s);
     *                  past it the phone is closed with 1008 and counted as a refusal, so sockets that never pair
     *                  cannot hold a PC's {@link #MAX_PHONES} slots
     * @param forgetEvery a PC's {@code forget-push} runs at most once in this (10 s); one asked for sooner runs at
     *                    its end, once
     */
    record Timing(Duration dataWait, Duration idle, Duration seenEvery, Duration pairWait, Duration forgetEvery) {
        static final Duration PAIR_WAIT = Duration.ofSeconds(20);
        static final Duration FORGET_EVERY = Duration.ofSeconds(10);
        static final Timing DEFAULT = new Timing(Duration.ofSeconds(10), Duration.ofSeconds(120), Duration.ofHours(1));

        /** With the default {@link #PAIR_WAIT} and {@link #FORGET_EVERY}. */
        Timing(Duration dataWait, Duration idle, Duration seenEvery) {
            this(dataWait, idle, seenEvery, PAIR_WAIT, FORGET_EVERY);
        }
    }

    /** The close reason of a phone the PC did not confirm in {@link Timing#pairWait}. */
    static final String NOT_PAIRED = "Not paired in time";

    /**
     * The bandwidth caps, in bytes a second, on what PCs send to phones.
     *
     * @param socketBytesPerSecond each data socket's own cap ({@link #SOCKET}, 3 Mbit/s)
     * @param totalBytesPerSecond  all data sockets together
     */
    record Caps(long socketBytesPerSecond, long totalBytesPerSecond) {
        static final long SOCKET = 375_000;

        /** The default per-socket cap and a total of {@code totalMbit} Mbit/s. */
        static Caps of(int totalMbit) {
            return new Caps(SOCKET, totalMbit * 125_000L);
        }
    }

    private final Store store;
    private final Waker waker;
    private final Object pushLock = new Object();
    private final Clock clock;
    private final Timing timing;
    private final Caps caps;
    private final String trustedProxy;
    private final RateLimiter phoneLimiter;
    private final ScheduledExecutorService timer;
    // The delays are real waits, so the throttles run on System.nanoTime (monotonic), not the clock tests move by hand.
    private final Throttle total;
    private final ScheduledExecutorService pacer;
    /**
     * One thread for the database calls sockets ask for (seen, register, unregister and forget push), with a bounded
     * queue ({@link #STORE_SLOTS}): a flood of droppable calls is capped per PC and dropped, revocations are merged one
     * per PC and never dropped; none holds a Jetty thread or opens many connections.
     */
    private final ThreadPoolExecutor storeWork;
    private final Object storeLock = new Object();
    // Guarded by storeLock: what waits on the store thread.
    private final java.util.Set<String> queuedKeys = new java.util.HashSet<>();
    private final Map<String, Integer> queuedPerPc = new HashMap<>();
    private int queuedOptional;
    /** The revocations owed, one per PC, oldest first. */
    private final Map<String, Revocation> revocations = new java.util.LinkedHashMap<>();
    private boolean drainQueued;
    /** Orders registers against revocations: when each queued register, and each recent revocation, was asked for. */
    private long storeSeq;
    private final Map<String, Long> revokedAt = new HashMap<>();
    private long everythingRevokedAt;
    // Guarded by this: each PC's forget-push interval, kept across its control sockets.
    private final Map<String, ForgetRate> forgets = new HashMap<>();

    // Guarded by this.
    private final Map<String, PcLink> links = new HashMap<>();
    private final Map<String, PhoneSocket> phones = new HashMap<>();
    private final Map<String, Strikes> strikes = new HashMap<>();
    private Instant nextStrikeSweep = Instant.MIN;

    Pairings(Store store, Waker waker, Clock clock, Timing timing, Caps caps, String trustedProxy) {
        this.store = store;
        this.waker = waker;
        this.clock = clock;
        this.timing = timing;
        this.caps = caps;
        this.trustedProxy = trustedProxy;
        this.phoneLimiter = new RateLimiter(PHONES_PER_MINUTE, Duration.ofMinutes(1), clock);
        this.total = new Throttle(caps.totalBytesPerSecond(), System::nanoTime);
        this.pacer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-pacer");
            thread.setDaemon(true);
            return thread;
        });
        this.timer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-pairings");
            thread.setDaemon(true);
            return thread;
        });
        this.storeWork = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(STORE_SLOTS), task -> {
                    Thread thread = new Thread(task, "relay-store");
                    thread.setDaemon(true);
                    return thread;
                });
        long every = timing.seenEvery().toMillis();
        timer.scheduleAtFixedRate(this::tick, every, every, TimeUnit.MILLISECONDS);
    }

    /** Sets the socket limits and maps the three socket paths onto {@code container}. */
    void configure(ServerWebSocketContainer container) {
        container.setIdleTimeout(timing.idle());
        container.setMaxTextMessageSize(MAX_MESSAGE);
        container.setMaxBinaryMessageSize(MAX_MESSAGE);
        container.addMapping(PC, (request, response, callback) -> {
            String pcId = authorized(request, response, callback);
            return pcId == null ? null : new PcLink(this, pcId);
        });
        container.addMapping(PC + "/*", (request, response, callback) -> {
            String pcId = authorized(request, response, callback);
            if (pcId == null) return null;
            String connId = tail(request, PC + "/");
            if (!waiting(pcId, connId)) {
                Response.writeError(request, response, callback, HttpStatus.NOT_FOUND_404);
                return null;
            }
            return new DataSocket(this, pcId, connId);
        });
        container.addMapping(PHONE + "*", (request, response, callback) -> {
            String pcId = tail(request, PHONE);
            if (!ID.matcher(pcId).matches()) {
                Response.writeError(request, response, callback, HttpStatus.NOT_FOUND_404);
                return null;
            }
            String ip = ClientIp.of(request, trustedProxy);
            if (blocked(pcId, ip) || !phoneLimiter.tryAcquire(ip)) {
                Response.writeError(request, response, callback, HttpStatus.TOO_MANY_REQUESTS_429);
                return null;
            }
            return new PhoneSocket(this, pcId, ip);
        });
    }

    /** The path after {@code prefix}; empty when the path is the prefix without its last slash. */
    private static String tail(Request request, String prefix) {
        String path = request.getHttpURI().getPath();
        return path.length() <= prefix.length() ? "" : path.substring(prefix.length());
    }

    /** The {@code pcId} the PC proved with its secret; else writes the error and answers null. */
    private String authorized(Request request, Response response, Callback callback) {
        String pcId = request.getHeaders().get("X-Pc-Id");
        String authorization = request.getHeaders().get(HttpHeader.AUTHORIZATION);
        if (pcId == null || authorization == null || !authorization.startsWith(BEARER)) {
            Response.writeError(request, response, callback, HttpStatus.UNAUTHORIZED_401);
            return null;
        }
        try {
            if (store.checkPc(pcId, Ids.hash(authorization.substring(BEARER.length())))) return pcId;
        } catch (RuntimeException e) {
            RelayServer.log("auth-failed", Map.of("error", e.getClass().getSimpleName()));
            Response.writeError(request, response, callback, HttpStatus.SERVICE_UNAVAILABLE_503);
            return null;
        }
        Response.writeError(request, response, callback, HttpStatus.UNAUTHORIZED_401);
        return null;
    }

    // --- control sockets ---

    void controlOpened(PcLink link) {
        PcLink old;
        List<PipeEnd> orphans;
        synchronized (this) {
            old = links.put(link.pcId, link);
            orphans = old == null ? List.of() : release(old);
        }
        seen(link.pcId);
        RelayServer.log("pc-connected", Map.of("pcId", link.pcId, "replaced", old != null));
        if (old != null) old.sendThenClose(new RelayMessage.Replaced(), StatusCode.NORMAL, "Replaced");
        closeAll(orphans, "The PC reconnected");
    }

    void controlClosed(PcLink link) {
        List<PipeEnd> orphans;
        boolean wasCurrent;
        synchronized (this) {
            wasCurrent = links.remove(link.pcId, link);
            orphans = release(link);
        }
        if (wasCurrent) RelayServer.log("pc-disconnected", Map.of("pcId", link.pcId));
        closeAll(orphans, "The PC left");
    }

    /**
     * The PC confirmed the phone's key: tell the phone, and end its pairing deadline. A {@code connId} not of this PC
     * is ignored.
     */
    void paired(PcLink link, String connId) {
        PhoneSocket phone;
        synchronized (this) {
            phone = phones.get(connId);
            if (phone == null || phone.link != link) return;
            if (phone.data != null) phone.timeout.cancel(false);
            phone.paired = true;
        }
        phone.sendText(new RelayMessage.Paired("").json());
    }

    /** The PC asked to wake its phones. */
    void wake(PcLink link) {
        waker.wake(link.pcId);
    }

    /**
     * The PC reset its token: forget every push registration it has. At most once per {@link Timing#forgetEvery} per
     * PC (not per control socket, so a reconnect does not reset it); one asked for sooner is kept (once, however many
     * came) and runs when the interval ends.
     */
    void forgetPush(PcLink link) {
        String pcId = link.pcId;
        long wait;
        synchronized (this) {
            long now = System.nanoTime();
            if (forgets.size() > FORGETS_KEPT) {
                forgets.values().removeIf(f -> !f.pending && now - f.lastNanos >= timing.forgetEvery().toNanos());
            }
            ForgetRate rate = forgets.get(pcId);
            if (rate != null && rate.pending) return;
            wait = rate == null ? 0 : timing.forgetEvery().toNanos() - (now - rate.lastNanos);
            if (rate == null) forgets.put(pcId, rate = new ForgetRate());
            if (wait > 0) {
                rate.pending = true;
            } else {
                rate.lastNanos = now;
            }
        }
        if (wait <= 0) {
            revokeAll(pcId);
            return;
        }
        try {
            timer.schedule(() -> {
                synchronized (this) {
                    ForgetRate rate = forgets.computeIfAbsent(pcId, id -> new ForgetRate());
                    rate.pending = false;
                    rate.lastNanos = System.nanoTime();
                }
                revokeAll(pcId);
            }, wait, TimeUnit.NANOSECONDS);
        } catch (RejectedExecutionException stopping) {
            // The relay is stopping: the PC sends its owed forget-push again on its next connection.
        }
    }

    /** When one PC last forgot (System.nanoTime) and whether a forget waits for its interval; guarded by this. */
    private static final class ForgetRate {
        long lastNanos;
        boolean pending;
    }

    /**
     * A paired phone offers its FCM token. Ignored when blank or over {@value #MAX_PUSH_TOKEN} characters, when the PC
     * already has {@value #MAX_PUSH_TARGETS} tokens, and when the token is already there. Runs on the store thread.
     */
    void registerPush(String pcId, String token) {
        if (token.isBlank() || token.length() > MAX_PUSH_TOKEN) return;
        String tokenKey = pcId + " " + token;
        synchronized (storeLock) {
            Revocation owed = revocations.get(pcId);
            if (owed != null && owed.all) {
                // A forget waits for this PC: the token is added after it, so the forget cannot erase it.
                if (owed.readd.size() < MAX_PUSH_TARGETS) owed.readd.add(token);
                else RelayServer.log("push-register-dropped", Map.of("pcId", pcId, "reason", "too many targets"));
                return;
            }
            if (owed != null) owed.tokens.remove(token);   // registered again since: that unregister is void
            long asked = ++storeSeq;
            optional("push-register", pcId, "register " + tokenKey, () -> {
                synchronized (storeLock) {
                    // A forget of this PC, or an unregister of this token, asked for after this register wins.
                    long revoked = Math.max(everythingRevokedAt,
                            Math.max(revokedAt.getOrDefault(pcId, 0L), revokedAt.getOrDefault(tokenKey, 0L)));
                    if (revoked > asked) return;
                }
                addTarget(pcId, token);
            });
        }
    }

    private void addTarget(String pcId, String token) {
        synchronized (pushLock) {
            List<String> known = store.pushTargets(pcId);
            if (known.contains(token)) return;
            if (known.size() >= MAX_PUSH_TARGETS) {
                RelayServer.log("push-register-ignored", Map.of("pcId", pcId, "reason", "too many targets"));
                return;
            }
            store.addPushTarget(pcId, token);
        }
        RelayServer.log("push-registered", Map.of("pcId", pcId));
    }

    /** A paired phone forgot this PC: drop its token for this PC only. Runs on the store thread, never dropped. */
    void unregisterPush(String pcId, String token) {
        if (token.isBlank() || token.length() > MAX_PUSH_TOKEN) return;
        synchronized (storeLock) {
            Revocation owed = revocations.computeIfAbsent(pcId, id -> new Revocation());
            if (owed.all) {
                owed.readd.remove(token);
            } else {
                owed.tokens.add(token);
                if (owed.tokens.size() > MAX_PUSH_TARGETS) {
                    // More distinct tokens than a PC can hold: forgetting all of them is the bounded revocation.
                    owed.all = true;
                    owed.tokens.clear();
                    RelayServer.log("push-unregister-widened", Map.of("pcId", pcId));
                }
            }
            stamp(pcId + " " + token);
            drainSoon();
        }
    }

    /** Every push registration of {@code pcId} goes; on the store thread, never dropped, at most one waiting. */
    private void revokeAll(String pcId) {
        synchronized (storeLock) {
            Revocation owed = revocations.computeIfAbsent(pcId, id -> new Revocation());
            owed.all = true;
            owed.tokens.clear();
            owed.readd.clear();
            stamp(pcId);
            drainSoon();
        }
    }

    /**
     * Marks {@code key} (a PC, or a PC and a token) revoked now, for the registers already queued. Past
     * {@link #STAMPS_KEPT} stamps one stamp covers every key: the queued registers are then skipped, which only costs
     * their phones a registration until their next connection. Holds storeLock.
     */
    private void stamp(String key) {
        if (queuedOptional == 0) return;
        if (revokedAt.size() < STAMPS_KEPT) revokedAt.put(key, ++storeSeq);
        else everythingRevokedAt = ++storeSeq;
    }

    /**
     * What is owed to one PC's push registrations: all of them gone ({@code all}, then the tokens registered since put
     * back), or only some. One per PC, merged in place, so revocations neither get dropped nor pile up: a PC owes at
     * most one forget and {@value #MAX_PUSH_TARGETS} unregisters. Guarded by storeLock.
     */
    private static final class Revocation {
        boolean all;
        final java.util.Set<String> tokens = new java.util.LinkedHashSet<>();
        final java.util.Set<String> readd = new java.util.LinkedHashSet<>();
        int failures;
    }

    /** Puts one drain of {@link #revocations} on the store thread unless one already waits there. Holds storeLock. */
    private void drainSoon() {
        if (drainQueued) return;
        drainQueued = true;
        submit(this::drain);
    }

    /** On the store thread: runs every owed revocation, oldest PC first. */
    private void drain() {
        while (true) {
            String pcId;
            Revocation owed;
            synchronized (storeLock) {
                var first = revocations.entrySet().iterator();
                if (!first.hasNext()) {
                    drainQueued = false;
                    return;
                }
                var entry = first.next();
                first.remove();
                pcId = entry.getKey();
                owed = entry.getValue();
            }
            try {
                revoke(pcId, owed);
            } catch (RuntimeException e) {
                failed(pcId, owed, e);
            }
        }
    }

    private void revoke(String pcId, Revocation owed) {
        if (owed.all) {
            synchronized (pushLock) {
                store.removePushTargets(pcId);
            }
            RelayServer.log("push-forgotten", Map.of("pcId", pcId));
            for (String token : owed.readd) addTarget(pcId, token);
            return;
        }
        if (owed.tokens.isEmpty()) return;
        synchronized (pushLock) {
            for (String token : owed.tokens) store.removePushTarget(pcId, token);
        }
        RelayServer.log("push-unregistered", Map.of("pcId", pcId, "tokens", owed.tokens.size()));
    }

    /**
     * The database failed a revocation: it is merged back and tried again {@link #REVOKE_RETRY} later, without end.
     * Merging keeps it bounded, and it errs toward revoking: a forget tried again may also erase a token registered
     * in between, which its phone registers again on its next connection.
     */
    private void failed(String pcId, Revocation owed, RuntimeException e) {
        owed.failures++;
        RelayServer.log(owed.all ? "push-forget-failed" : "push-unregister-failed",
                Map.of("pcId", pcId, "error", e.getClass().getSimpleName(), "attempt", owed.failures));
        try {
            timer.schedule(() -> {
                synchronized (storeLock) {
                    Revocation newer = revocations.get(pcId);
                    if (newer == null) {
                        revocations.put(pcId, owed);
                    } else if (newer.all) {
                        newer.failures = owed.failures;
                    } else if (owed.all) {
                        owed.readd.removeAll(newer.tokens);
                        revocations.put(pcId, owed);
                    } else {
                        newer.tokens.addAll(owed.tokens);
                        if (newer.tokens.size() > MAX_PUSH_TARGETS) {
                            newer.all = true;
                            newer.tokens.clear();
                        }
                    }
                    drainSoon();
                }
            }, REVOKE_RETRY.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException stopping) {
            // The relay is stopping: the PC sends an owed forget-push again on its next connection.
        }
    }

    /** The revocations waiting for the store thread, by PC; for tests. */
    int owedRevocations() {
        synchronized (storeLock) {
            return revocations.size();
        }
    }

    /**
     * A store call that may be dropped ({@code seen}, {@code register-push}): the PC or phone does it again on its
     * next connection. Dropped when the same call ({@code key}) is already queued, when {@code pcId} already has
     * {@link #STORE_PER_PC} droppable calls queued, or when {@link #STORE_QUEUE} are queued in all. So one PC (or its
     * phones) can fill neither the queue nor another PC's share of it.
     */
    private void optional(String event, String pcId, String key, Runnable work) {
        synchronized (storeLock) {
            String reason = null;
            if (queuedKeys.contains(key)) reason = "already queued";
            else if (queuedOptional >= STORE_QUEUE) reason = "store queue full";
            else if (queuedPerPc.getOrDefault(pcId, 0) >= STORE_PER_PC) reason = "too many for this PC";
            if (reason != null) {
                if (!"already queued".equals(reason)) {
                    RelayServer.log(event + "-dropped", Map.of("pcId", pcId, "reason", reason));
                }
                return;
            }
            queuedKeys.add(key);
            queuedOptional++;
            queuedPerPc.merge(pcId, 1, Integer::sum);
        }
        submit(() -> {
            synchronized (storeLock) {
                queuedKeys.remove(key);
                queuedOptional--;
                queuedPerPc.computeIfPresent(pcId, (id, n) -> n == 1 ? null : n - 1);
            }
            try {
                work.run();
            } catch (RuntimeException e) {
                RelayServer.log(event + "-failed", Map.of("pcId", pcId, "error", e.getClass().getSimpleName()));
            } finally {
                synchronized (storeLock) {
                    // The stamps only matter to registers still queued: with none left, they go.
                    if (queuedOptional == 0) {
                        revokedAt.clear();
                        everythingRevokedAt = 0;
                    }
                }
            }
        });
    }

    /**
     * Queues {@code task} on the store thread. The queue holds {@link #STORE_SLOTS}: {@link #optional} keeps its calls
     * to {@link #STORE_QUEUE} of them, a drain of the revocations takes one at most, and the rest is for
     * {@link #flushStore}; so only a stopping relay rejects.
     */
    private void submit(Runnable task) {
        try {
            storeWork.execute(task);
        } catch (RejectedExecutionException stopping) {
            RelayServer.log("store-rejected", Map.of("reason", storeWork.isShutdown() ? "stopping" : "queue full"));
        }
    }

    /** Waits until every store call asked for before this one has run; for tests. */
    void flushStore() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        storeWork.execute(done::countDown);
        if (!done.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("the store thread is stuck");
    }

    /** The PC will not serve this phone: close it, and count it against the phone's address. */
    void refused(PcLink link, String connId) {
        PhoneSocket phone;
        synchronized (this) {
            phone = phones.get(connId);
            if (phone == null || phone.link != link) return;
            strike(phone.pcId, phone.ip);
        }
        phone.close(StatusCode.POLICY_VIOLATION, "The PC refused");
    }

    // --- phone and data sockets ---

    void phoneOpened(PhoneSocket phone) {
        PcLink link;
        boolean busy = false;
        synchronized (this) {
            link = links.get(phone.pcId);
            if (link != null && (link.phones.size() >= MAX_PHONES || total.saturated())) {
                busy = true;
            } else if (link != null) {
                phone.connId = Ids.pcId();
                phone.link = link;
                link.phones.add(phone);
                phones.put(phone.connId, phone);
                phone.timeout = timer.schedule(() -> expire(phone), timing.dataWait().toMillis(),
                        TimeUnit.MILLISECONDS);
            }
        }
        if (link == null) {
            phone.sendThenClose(new RelayMessage.Offline().json(), StatusCode.NORMAL, "Offline");
        } else if (busy) {
            phone.sendThenClose(new RelayMessage.Busy().json(), StatusCode.NORMAL, "Busy");
        } else {
            link.send(new RelayMessage.Incoming(phone.connId));
        }
    }

    /** Whether a phone of {@code pcId} waits on {@code connId} for its data socket. */
    private synchronized boolean waiting(String pcId, String connId) {
        PhoneSocket phone = phones.get(connId);
        return phone != null && phone.pcId.equals(pcId) && phone.data == null;
    }

    void dataOpened(DataSocket data) {
        PhoneSocket phone;
        synchronized (this) {
            phone = phones.get(data.connId);
            if (phone != null && phone.pcId.equals(data.pcId) && phone.data == null) {
                phone.data = data;
                phone.timeout.cancel(false);
                // From here the PC has the phone's frames; it must confirm it (paired) in time or the slot comes free.
                if (!phone.paired) {
                    PhoneSocket waiting = phone;
                    phone.timeout = timer.schedule(() -> unpaired(waiting), timing.pairWait().toMillis(),
                            TimeUnit.MILLISECONDS);
                }
                data.phone = phone;
                data.setPeer(phone);
            } else {
                phone = null;
            }
        }
        if (phone == null) {
            data.close(StatusCode.NORMAL, "No phone waits");
        } else {
            phone.attach(data);
        }
    }

    /** One end of a pipe closed (or failed): forget it, close the other end. */
    void closed(PipeEnd end) {
        PipeEnd other;
        synchronized (this) {
            if (end instanceof PhoneSocket phone) {
                other = phone.data;
                forget(phone);
            } else {
                PhoneSocket phone = ((DataSocket) end).phone;
                other = phone;
                if (phone != null) forget(phone);
            }
        }
        if (other != null) other.close(StatusCode.NORMAL, "The other end left");
    }

    private void expire(PhoneSocket phone) {
        synchronized (this) {
            if (phone.data != null || phones.get(phone.connId) != phone) return;
            forget(phone);
        }
        phone.close(StatusCode.NORMAL, "The PC did not answer");
    }

    /**
     * The PC held the phone's data socket for {@link Timing#pairWait} without confirming it: close the phone (1008), and
     * count it against the phone's address for this PC, as a refusal. Its data socket follows ({@link #closed}).
     */
    private void unpaired(PhoneSocket phone) {
        synchronized (this) {
            if (phone.paired || phones.get(phone.connId) != phone) return;
            strike(phone.pcId, phone.ip);
            forget(phone);
        }
        RelayServer.log("phone-unpaired", Map.of("pcId", phone.pcId));
        phone.close(StatusCode.POLICY_VIOLATION, NOT_PAIRED);
    }

    /** Under the lock: drops the phone from the maps. */
    private void forget(PhoneSocket phone) {
        if (phone.connId == null) return;
        phones.remove(phone.connId, phone);
        phone.link.phones.remove(phone);
        phone.timeout.cancel(false);
    }

    /** Under the lock: takes every phone off {@code link}; answers the phones and their data sockets, to close. */
    private List<PipeEnd> release(PcLink link) {
        List<PipeEnd> ends = new ArrayList<>();
        for (PhoneSocket phone : link.phones) {
            phones.remove(phone.connId, phone);
            phone.timeout.cancel(false);
            ends.add(phone);
            if (phone.data != null) ends.add(phone.data);
        }
        link.phones.clear();
        return ends;
    }

    private static void closeAll(List<PipeEnd> ends, String reason) {
        for (PipeEnd end : ends) end.close(StatusCode.NORMAL, reason);
    }

    // --- bandwidth ---

    /** A new data socket's own bucket. */
    Throttle socketThrottle() {
        return new Throttle(caps.socketBytesPerSecond(), System::nanoTime);
    }

    /** Charges {@code bytes} to the total cap; answers how long they must wait. */
    long chargeTotal(int bytes) {
        return total.delayNanos(bytes);
    }

    /**
     * Runs {@code task} after {@code nanos} on the pacer thread, so no Jetty thread sleeps. If the relay is already
     * stopping, runs it now: the socket is going away anyway.
     */
    void later(Runnable task, long nanos) {
        try {
            pacer.schedule(task, nanos, TimeUnit.NANOSECONDS);
        } catch (RejectedExecutionException stopped) {
            task.run();
        }
    }

    // --- refusals ---

    /**
     * One PC's refusals of one client: after {@link #REFUSALS} inside {@link #REFUSAL_BLOCK}, that client is blocked
     * from that PC as long. Keyed by PC too, so a hostile PC refusing on purpose cannot lock a shared address (a
     * mobile carrier's NAT) out of every other PC.
     */
    private static final class Strikes {
        int count;
        Instant since;
        Instant blockedUntil = Instant.MIN;

        boolean expired(Instant now) {
            return !now.isBefore(blockedUntil) && (since == null || !now.isBefore(since.plus(REFUSAL_BLOCK)));
        }
    }

    private static String strikeKey(String pcId, String ip) {
        return pcId + ' ' + RateLimiter.key(ip);
    }

    /** Under the lock. Once a {@link #REFUSAL_BLOCK}, drops the entries that no longer count, so the map stays small. */
    private void strike(String pcId, String ip) {
        Instant now = clock.instant();
        if (!now.isBefore(nextStrikeSweep)) {
            strikes.values().removeIf(s -> s.expired(now));
            nextStrikeSweep = now.plus(REFUSAL_BLOCK);
        }
        Strikes mine = strikes.computeIfAbsent(strikeKey(pcId, ip), k -> new Strikes());
        if (mine.since == null || !now.isBefore(mine.since.plus(REFUSAL_BLOCK))) {
            mine.count = 0;
            mine.since = now;
        }
        if (++mine.count >= REFUSALS) {
            mine.blockedUntil = now.plus(REFUSAL_BLOCK);
            mine.count = 0;
            mine.since = null;
            RelayServer.log("phone-blocked", Map.of("pcId", pcId, "minutes", REFUSAL_BLOCK.toMinutes()));
        }
    }

    private synchronized boolean blocked(String pcId, String ip) {
        Strikes mine = strikes.get(strikeKey(pcId, ip));
        return mine != null && clock.instant().isBefore(mine.blockedUntil);
    }

    /** How many (PC, client) refusal entries are kept. */
    synchronized int strikeCount() {
        return strikes.size();
    }

    // --- timers ---

    /** Marks every connected PC seen. */
    private void tick() {
        List<String> connected;
        synchronized (this) {
            connected = new ArrayList<>(links.keySet());
        }
        connected.forEach(this::seen);
    }

    /** On the store thread, so a slow database delays neither a socket nor the timer's deadlines. */
    private void seen(String pcId) {
        optional("seen", pcId, "seen " + pcId, () -> store.seen(pcId));
    }

    @Override
    public void close() {
        timer.shutdownNow();
        pacer.shutdownNow();
        storeWork.shutdownNow();
    }
}
