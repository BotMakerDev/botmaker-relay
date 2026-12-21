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
 * cause run on {@link #STORE_STRIPES} store threads (one per PC, by {@code pcId}), each with a bounded queue, and a
 * push change that cannot run is answered {@code push-nack}.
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
    /**
     * Store threads: a PC's database calls always run on the same one ({@code pcId}'s stripe), so one socket's
     * register and unregister of a token apply in the order sent. As many as the database connections.
     */
    static final int STORE_STRIPES = 4;
    /**
     * A PC's push changes queued or running at once, at most; past it that PC only is answered {@code push-nack},
     * so one PC cannot fill a store thread's queue shared with other PCs.
     */
    static final int STORE_PER_PC = 4;
    /** {@code seen} calls waiting (a PC's connect, the hourly sweep), at most; past it one is skipped and logged. */
    static final int SEEN_QUEUE = 64;
    /**
     * Relay answers ({@code push-ack}, {@code push-nack}) a socket has not yet taken off the wire, at most; past it
     * the socket is closed (it reconnects), so a client that never reads cannot pile them up. Never blocks.
     */
    static final int MAX_UNSENT_ANSWERS = 16;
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
     */
    record Timing(Duration dataWait, Duration idle, Duration seenEvery, Duration pairWait) {
        static final Duration PAIR_WAIT = Duration.ofSeconds(20);
        static final Timing DEFAULT = new Timing(Duration.ofSeconds(10), Duration.ofSeconds(120), Duration.ofHours(1));

        /** With the default {@link #PAIR_WAIT}. */
        Timing(Duration dataWait, Duration idle, Duration seenEvery) {
            this(dataWait, idle, seenEvery, PAIR_WAIT);
        }
    }

    /** The close reason of a phone the PC did not confirm in {@link Timing#pairWait}. */
    static final String NOT_PAIRED = "Not paired in time";

    /**
     * The bandwidth caps, in bytes a second, on what PCs send to phones.
     *
     * @param socketBytesPerSecond each data socket's own cap ({@link #SOCKET}, 3 Mbit/s)
     * @param totalBytesPerSecond  all data sockets together
     * @param storeQueue           push changes waiting on each store thread, at most ({@link #STORE_QUEUE}); past
     *                             it a push change is answered {@code push-nack}
     */
    record Caps(long socketBytesPerSecond, long totalBytesPerSecond, int storeQueue) {
        static final long SOCKET = 375_000;
        static final int STORE_QUEUE = 64;

        Caps(long socketBytesPerSecond, long totalBytesPerSecond) {
            this(socketBytesPerSecond, totalBytesPerSecond, STORE_QUEUE);
        }

        /** The default per-socket cap and a total of {@code totalMbit} Mbit/s. */
        static Caps of(int totalMbit) {
            return new Caps(SOCKET, totalMbit * 125_000L);
        }
    }

    private final Store store;
    private final Waker waker;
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
     * The push changes sockets ask for (register, unregister and forget push), off the socket threads: a bounded
     * queue per store thread, so a flood waits there or is refused, never holds Jetty threads, and never opens more
     * connections than the store has.
     */
    private final StripedWork storeWork;
    /** Push changes queued or running per PC (absent at zero), at most {@link #STORE_PER_PC}. */
    private final java.util.concurrent.ConcurrentHashMap<String, Integer> storePerPc =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** The {@code seen} calls: on their own thread, batched hourly into one statement. */
    private final ThreadPoolExecutor seenWork;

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
        this.storeWork = new StripedWork(STORE_STRIPES, caps.storeQueue(), "relay-store");
        this.seenWork = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(SEEN_QUEUE),
                task -> {
                    Thread thread = new Thread(task, "relay-seen");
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
            if (pcId == null) return null;
            // Read before the socket exists, so its gate is shut from the first moment if it must re-key.
            boolean rekeyDue;
            try {
                rekeyDue = store.rekeyDue(pcId);
            } catch (RuntimeException e) {
                RelayServer.log("auth-failed", Map.of("error", e.getClass().getSimpleName()));
                Response.writeError(request, response, callback, HttpStatus.SERVICE_UNAVAILABLE_503);
                return null;
            }
            return new PcLink(this, pcId, rekeyDue);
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
        seen(List.of(link.pcId));
        RelayServer.log("pc-connected", Map.of("pcId", link.pcId, "replaced", old != null));
        if (old != null) old.sendThenClose(new RelayMessage.Replaced(), StatusCode.NORMAL, "Replaced");
        closeAll(orphans, "The PC reconnected");
        onPcThread(link, "rekey-check", () -> checkRekey(link));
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
        AccountHub hub = accounts;
        if (hub != null) hub.pcClosed(link);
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

    /** True when the PC's control socket is open. */
    synchronized boolean online(String pcId) {
        return links.containsKey(pcId);
    }

    /**
     * Sends a relay message to the PC's control socket, if open; bounded like its other answers, so a PC that never
     * reads is closed rather than piling them up. False when the PC has no control socket.
     */
    boolean toPc(String pcId, RelayMessage message) {
        PcLink link;
        synchronized (this) {
            link = links.get(pcId);
        }
        if (link == null) return false;
        link.answer(message);
        return true;
    }

    /** The PC asked to wake its phones. */
    void wake(PcLink link) {
        waker.wake(link.pcId);
    }

    // --- account messages and the re-key gate ---
    //
    // A PC's account messages, its rekeyed and the relay's rekey-due all run on the PC's store thread (by pcId), in
    // order. While a PC must re-key, its gate is shut: no phone socket is routed to it (busy) until its rekeyed.

    /** The account side, or null when accounts are off. Set once, before the relay accepts sockets. */
    private volatile AccountHub accounts;

    void accounts(AccountHub hub) {
        this.accounts = hub;
    }

    /** An account message from the PC; {@code rekeyed} is handled here, the rest by {@link AccountHub#fromPc}. */
    void account(PcLink link, String of, RelayMessage message) {
        onPcThread(link, of, () -> {
            if (message instanceof RelayMessage.Rekeyed rekeyed) {
                rekeyed(link, rekeyed);
                return;
            }
            AccountHub hub = accounts;
            if (hub != null) {
                hub.fromPc(link, message);
            } else if (message instanceof RelayMessage.Claim) {
                link.answer(new RelayMessage.ClaimRefused("accounts-off"));
            }
        });
    }

    /**
     * Runs {@code task} on the PC's store thread. Past {@link PcLink#MAX_ACCOUNT_IN_FLIGHT} queued for the PC, a full
     * queue or a store failure, the control socket closes (1013): the PC reconnects and the relay checks its re-key
     * state afresh, so nothing is left half done silently.
     */
    private void onPcThread(PcLink link, String of, Runnable task) {
        if (link.accountInFlight.incrementAndGet() > PcLink.MAX_ACCOUNT_IN_FLIGHT) {
            link.accountInFlight.decrementAndGet();
            RelayServer.log(of + "-refused", Map.of("pcId", link.pcId, "reason", "too many queued for this PC"));
            link.close(StatusCode.TRY_AGAIN_LATER, "Too many account messages");
            return;
        }
        boolean queued = storeWork.submit(link.pcId, () -> {
            try {
                task.run();
            } catch (RuntimeException e) {
                RelayServer.log(of + "-failed", Map.of("pcId", link.pcId, "error", e.getClass().getSimpleName()));
                link.close(StatusCode.TRY_AGAIN_LATER, "Try again");
            } finally {
                link.accountInFlight.decrementAndGet();
            }
        });
        if (!queued) {
            link.accountInFlight.decrementAndGet();
            RelayServer.log(of + "-refused", Map.of("pcId", link.pcId, "reason", "store queue full"));
            link.close(StatusCode.TRY_AGAIN_LATER, "Try again");
        }
    }

    /**
     * The store marked {@code pcId} to re-key (a device removed, the PC released, its account deleted): if the PC is
     * connected, its gate shuts at once, every phone on it (on the old pairing) is closed, and it is told
     * {@code rekey-due}. An offline PC hears it when its control socket opens.
     */
    void rekeyNow(String pcId) {
        PcLink link;
        List<PipeEnd> orphans;
        synchronized (this) {
            link = links.get(pcId);
            if (link == null) return;
            orphans = shutGate(link);
        }
        closeAll(orphans, "The PC re-keys");
        onPcThread(link, "rekey-due", () -> sendRekeyDue(link));
    }

    /** Under the lock: shuts the link's gate and takes its phones off; answers them, to close. */
    private List<PipeEnd> shutGate(PcLink link) {
        link.rekeyDue = true;
        link.gateEpoch++;
        return release(link);
    }

    /** On the PC's thread, once its control socket opened: tells it to re-key if it must, else opens its gate. */
    private void checkRekey(PcLink link) {
        long epoch;
        synchronized (this) {
            epoch = link.gateEpoch;
        }
        if (!store.rekeyDue(link.pcId)) {
            openGate(link, epoch);
            return;
        }
        List<PipeEnd> orphans;
        synchronized (this) {
            if (links.get(link.pcId) != link) return;
            orphans = shutGate(link);
        }
        closeAll(orphans, "The PC re-keys");
        sendRekeyDue(link);
    }

    /** {@code rekey-due} with the devices the new pairing is to be sealed to: those of the owner approved for it. */
    private void sendRekeyDue(PcLink link) {
        List<RelayMessage.RekeyDue.Entry> devices = new ArrayList<>();
        for (Store.DeviceRow row : store.approvedDevices(link.pcId)) {
            devices.add(new RelayMessage.RekeyDue.Entry(row.deviceId(), row.publicKey()));
        }
        link.rekeyAsked.incrementAndGet();
        link.answer(new RelayMessage.RekeyDue(devices));
        RelayServer.log("rekey-due", Map.of("pcId", link.pcId, "devices", devices.size()));
    }

    /**
     * The PC re-keyed. Accepted only from a PC that must re-key or was asked to; each blob is stored only for a device
     * of the PC's owner approved for it (others are dropped), the mark is cleared if no new one came meanwhile, and
     * then the gate opens and connected devices get their pairing. Delivered after the clear, so a device removed
     * during it never receives the new pairing (its rows went with it).
     */
    private void rekeyed(PcLink link, RelayMessage.Rekeyed message) {
        long epoch;
        synchronized (this) {
            epoch = link.gateEpoch;
        }
        java.util.OptionalLong generation = store.rekeyGeneration(link.pcId);
        if (generation.isEmpty() && link.rekeyAsked.get() <= 0) {
            RelayServer.log("rekeyed-refused", Map.of("pcId", link.pcId, "reason", "not due"));
            return;
        }
        link.rekeyAsked.updateAndGet(n -> Math.max(0, n - 1));
        java.util.Set<String> approved = new java.util.HashSet<>();
        for (Store.DeviceRow row : store.approvedDevices(link.pcId)) approved.add(row.deviceId());
        List<String> stored = new ArrayList<>();
        for (RelayMessage.Rekeyed.Entry entry : message.sealed()) {
            if (!approved.contains(entry.deviceId())) continue;
            store.putSealed(link.pcId, entry.deviceId(), RelayMessage.bytes(entry.blob()));
            stored.add(entry.deviceId());
        }
        if (generation.isPresent()) store.clearRekeyDue(link.pcId, generation.getAsLong());
        boolean open = !store.rekeyDue(link.pcId);
        if (open) openGate(link, epoch);
        RelayServer.log("rekeyed", Map.of("pcId", link.pcId, "sealed", stored.size(),
                "dropped", message.sealed().size() - stored.size(), "open", open));
        AccountHub hub = accounts;
        if (hub != null && !stored.isEmpty()) hub.deliverRekeyed(link.pcId, stored);
    }

    /** Opens the link's gate, unless it shut again since {@code epoch} or another socket took the PC's place. */
    private synchronized void openGate(PcLink link, long epoch) {
        if (link.gateEpoch == epoch && links.get(link.pcId) == link) link.rekeyDue = false;
    }

    // --- push registrations ---
    //
    // Each change is one idempotent SQL statement, run on the PC's store thread (so a socket's changes apply in the
    // order it sent them), and answered on the socket that asked: push-ack once it is done, push-nack when the
    // queue is full, the database failed, or a register is over the cap. A nack is never silent and never widened:
    // the sender retries (the PC sends forget-push again, the app keeps its unregistration as a debt).

    /** The PC reset its token: every push registration of this PC goes. */
    void forgetPush(PcLink link) {
        String pcId = link.pcId;
        push(pcId, "forget-push", link::answer, () -> {
            store.removePushTargets(pcId);
            RelayServer.log("push-forgotten", Map.of("pcId", pcId));
            return true;
        });
    }

    /**
     * A paired phone offers its FCM token for this PC. Refused when blank, over {@value #MAX_PUSH_TOKEN} characters,
     * or when the PC already has {@value #MAX_PUSH_TARGETS} other tokens (the store checks the cap in the statement).
     */
    void registerPush(PhoneSocket phone, String token) {
        String pcId = phone.pcId;
        if (token.isBlank() || token.length() > MAX_PUSH_TOKEN) {
            phone.answer(new RelayMessage.PushNack("register-push"));
            return;
        }
        push(pcId, "register-push", phone::answer, () -> {
            if (!store.addPushTarget(pcId, token, MAX_PUSH_TARGETS)) {
                RelayServer.log("push-register-refused", Map.of("pcId", pcId, "reason", "too many targets"));
                return false;
            }
            RelayServer.log("push-registered", Map.of("pcId", pcId));
            return true;
        });
    }

    /** A paired phone forgot this PC: its token goes for this PC only, never another PC's, never all of them. */
    void unregisterPush(PhoneSocket phone, String token) {
        String pcId = phone.pcId;
        if (token.isBlank() || token.length() > MAX_PUSH_TOKEN) {
            phone.answer(new RelayMessage.PushNack("unregister-push"));
            return;
        }
        push(pcId, "unregister-push", phone::answer, () -> {
            store.removePushTarget(pcId, token);
            RelayServer.log("push-unregistered", Map.of("pcId", pcId));
            return true;
        });
    }

    /** Runs {@code change} on {@code pcId}'s store thread and answers {@code push-ack} or {@code push-nack}. */
    private void push(String pcId, String of, java.util.function.Consumer<RelayMessage> answer,
                      java.util.function.BooleanSupplier change) {
        // Fairness: a PC holds at most STORE_PER_PC of its stripe's places, so it cannot fill one shared with others.
        if (storePerPc.merge(pcId, 1, Integer::sum) > STORE_PER_PC) {
            storeDone(pcId);
            RelayServer.log(of + "-refused", Map.of("pcId", pcId, "reason", "too many queued for this PC"));
            answer.accept(new RelayMessage.PushNack(of));
            return;
        }
        boolean queued = storeWork.submit(pcId, () -> {
            boolean done;
            try {
                done = change.getAsBoolean();
            } catch (RuntimeException e) {
                RelayServer.log(of + "-failed", Map.of("pcId", pcId, "error", e.getClass().getSimpleName()));
                done = false;
            } finally {
                storeDone(pcId);
            }
            answer.accept(done ? new RelayMessage.PushAck(of) : new RelayMessage.PushNack(of));
        });
        if (!queued) {
            storeDone(pcId);
            RelayServer.log(of + "-refused", Map.of("pcId", pcId, "reason", "store queue full"));
            answer.accept(new RelayMessage.PushNack(of));
        }
    }

    /** One of the PC's queued store calls ended; the count goes when it reaches zero. */
    private void storeDone(String pcId) {
        storePerPc.computeIfPresent(pcId, (id, n) -> n == 1 ? null : n - 1);
    }

    /** How many store calls are queued or running, in all; for tests (0 once idle: no count is left behind). */
    int storeQueued() {
        return storePerPc.values().stream().mapToInt(Integer::intValue).sum();
    }

    /** Waits until every store call asked for before this one has run; for tests. */
    void flushStore() throws InterruptedException {
        storeWork.flush();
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
            if (link != null && (link.rekeyDue || link.phones.size() >= MAX_PHONES || total.saturated())) {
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

    /** Marks every connected PC seen, in one statement. */
    private void tick() {
        List<String> connected;
        synchronized (this) {
            connected = new ArrayList<>(links.keySet());
        }
        seen(connected);
    }

    /**
     * On the seen thread, never the push stripes, so a slow database delays neither a socket, nor the timer's
     * deadlines, nor a push change.
     */
    private void seen(List<String> pcIds) {
        if (pcIds.isEmpty()) return;
        try {
            seenWork.execute(() -> {
                try {
                    store.seenAll(pcIds);
                } catch (RuntimeException e) {
                    RelayServer.log("seen-failed", Map.of("pcs", pcIds.size(), "error", e.getClass().getSimpleName()));
                }
            });
        } catch (RejectedExecutionException full) {
            // Skipped only: the PC is marked seen again within the hour, long before the 90-day cleanup.
            RelayServer.log("seen-skipped", Map.of("pcs", pcIds.size(), "reason", "seen queue full"));
        }
    }

    /** Waits until every seen call asked for before this one has run; for tests. */
    void flushSeen() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        seenWork.execute(done::countDown);
        if (!done.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("the seen thread is stuck");
    }

    /** Runs the hourly sweep now; for tests. */
    void sweepSeen() {
        tick();
    }

    @Override
    public void close() {
        timer.shutdownNow();
        pacer.shutdownNow();
        storeWork.close();
        seenWork.shutdownNow();
    }
}
