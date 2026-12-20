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
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Who is connected to whom. Each {@code pcId} has at most one {@link PcLink} (its control socket) and up to
 * {@link #MAX_PHONES} {@link PhoneSocket}s; each phone gets a {@code connId} (128 random bits) and is held until the PC
 * opens the {@link DataSocket} for it, or {@link Timing#dataWait} passes.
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
     */
    record Timing(Duration dataWait, Duration idle, Duration seenEvery) {
        static final Timing DEFAULT = new Timing(Duration.ofSeconds(10), Duration.ofSeconds(120), Duration.ofHours(1));
    }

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

    /** The PC confirmed the phone's key: tell the phone. A {@code connId} not of this PC is ignored. */
    void paired(PcLink link, String connId) {
        PhoneSocket phone;
        synchronized (this) {
            phone = phones.get(connId);
            if (phone == null || phone.link != link) return;
        }
        phone.paired = true;
        phone.sendText(new RelayMessage.Paired("").json());
    }

    /** The PC asked to wake its phones. */
    void wake(PcLink link) {
        waker.wake(link.pcId);
    }

    /** The PC reset its token: forget every push registration it has. */
    void forgetPush(PcLink link) {
        try {
            synchronized (pushLock) {
                store.removePushTargets(link.pcId);
            }
            RelayServer.log("push-forgotten", Map.of("pcId", link.pcId));
        } catch (RuntimeException e) {
            RelayServer.log("push-forget-failed", Map.of("pcId", link.pcId, "error", e.getClass().getSimpleName()));
        }
    }

    /**
     * A paired phone offers its FCM token. Ignored when blank or over {@value #MAX_PUSH_TOKEN} characters, when the PC
     * already has {@value #MAX_PUSH_TARGETS} tokens, and when the token is already there.
     */
    void registerPush(String pcId, String token) {
        if (token.isBlank() || token.length() > MAX_PUSH_TOKEN) return;
        try {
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
        } catch (RuntimeException e) {
            RelayServer.log("push-register-failed", Map.of("pcId", pcId, "error", e.getClass().getSimpleName()));
        }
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

    private void seen(String pcId) {
        try {
            store.seen(pcId);
        } catch (RuntimeException e) {
            RelayServer.log("seen-failed", Map.of("error", e.getClass().getSimpleName()));
        }
    }

    @Override
    public void close() {
        timer.shutdownNow();
        pacer.shutdownNow();
    }
}
