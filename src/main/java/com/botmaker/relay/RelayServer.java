// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.auth.IdTokens;
import com.botmaker.relay.push.NoPush;
import com.botmaker.relay.push.PushSender;
import com.botmaker.relay.store.Store;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.websocket.server.WebSocketUpgradeHandler;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * The relay's one embedded Jetty instance. It binds {@code 127.0.0.1} only: the public side is a reverse proxy
 * (Cloudflare Tunnel, Caddy) on the same machine. It answers {@code GET /health} and {@code POST /relay/register},
 * and upgrades the PC and phone sockets ({@link Pairings}); {@code /p/*} is the Pilot web app ({@link WebApp}).
 * With a Firebase project id it also upgrades {@code /relay/account} ({@link AccountHub}); without one that path is
 * a 404.
 * A daily task deletes the PCs unseen for 90 days.
 */
public final class RelayServer implements AutoCloseable {

    private static final String HOST = "127.0.0.1";
    /** How long one {@code /health} answer is reused, so a flood of probes never reaches the database. */
    private static final Duration HEALTH_TTL = Duration.ofSeconds(10);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Duration UNSEEN_LIMIT = Duration.ofDays(90);

    private final RelayConfig config;
    private final Store store;
    private final Clock clock;
    private final Pairings.Timing timing;
    private final Pairings.Caps caps;
    private final RegisterHandler register;
    private final PushSender push;
    private final Executor pushExecutor;
    private ExecutorService ownPushExecutor;
    private Server server;
    private ServerConnector connector;
    private ScheduledExecutorService cleaner;
    private Pairings pairings;
    private final IdTokens tokens;
    private AccountHub accounts;
    /** The token checker accounts use; null when accounts are off or the relay is stopped. */
    private IdTokens liveTokens;
    // Guarded by healthLock.
    private final Object healthLock = new Object();
    private byte[] health;
    private Instant healthUntil = Instant.MIN;

    /** A relay that sends no push ({@link NoPush}). */
    public RelayServer(RelayConfig config, Store store) {
        this(config, store, new NoPush());
    }

    /** A relay that wakes phones through {@code push}; see {@link RelayMain} for how it is chosen. */
    public RelayServer(RelayConfig config, Store store, PushSender push) {
        this(config, store, Clock.systemUTC(), Pairings.Timing.DEFAULT, Pairings.Caps.of(config.totalMbit()), push,
                null);
    }

    RelayServer(RelayConfig config, Store store, Clock clock) {
        this(config, store, clock, Pairings.Timing.DEFAULT);
    }

    /**
     * The clock drives the per-address limits, the wake limit and the 90-day cutoff; tests pass one they move by
     * hand, and shorter socket timings.
     */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing) {
        this(config, store, clock, timing, Pairings.Caps.of(config.totalMbit()));
    }

    /** As above, with the bandwidth caps given too (tests use small ones). */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing, Pairings.Caps caps) {
        this(config, store, clock, timing, caps, new NoPush(), null);
    }

    /**
     * As above, with the push sender and the executor its sends run on. A null executor means the relay's own small
     * pool (started and stopped with the relay); tests pass {@code Runnable::run} to send on the calling thread.
     */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing, Pairings.Caps caps,
                PushSender push, Executor pushExecutor) {
        this(config, store, clock, timing, caps, push, pushExecutor, null);
    }

    /**
     * As above, with the ID-token checker the account socket uses; null means Google's keys
     * ({@link IdTokens#remote}). Unused when the config has no Firebase project id: accounts are off.
     */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing, Pairings.Caps caps,
                PushSender push, Executor pushExecutor, IdTokens tokens) {
        this.tokens = tokens;
        this.config = config;
        this.store = store;
        this.clock = clock;
        this.timing = timing;
        this.caps = caps;
        this.push = push;
        this.pushExecutor = pushExecutor;
        this.register = new RegisterHandler(store, config.trustedProxy(), clock);
    }

    /** Starts listening on {@code config.port()}; port 0 picks a free one, which {@link #port()} then reports. */
    public synchronized void start() throws Exception {
        if (server != null) return;
        WebApp web = new WebApp(config.webDir());
        if (!web.enabled()) {
            log("web-disabled", Map.of("reason", "RELAY_WEB_DIR is not set"));
        } else if (!web.hasIndex()) {
            log("web-empty", Map.of("reason", "index.html missing in RELAY_WEB_DIR"));
        } else {
            log("web-enabled", Map.of());
        }
        Server built = new Server();
        ServerConnector bound = new ServerConnector(built);
        bound.setHost(HOST);
        bound.setPort(config.port());
        built.addConnector(bound);
        ExecutorService ownPool = pushExecutor == null ? newPushPool() : null;
        Waker waker = new Waker(store, push, clock, pushExecutor == null ? ownPool : pushExecutor);
        Pairings made = new Pairings(store, waker, clock, timing, caps, config.trustedProxy());
        String projectId = config.firebaseProjectId();
        IdTokens checker = projectId == null ? null : tokens != null ? tokens : IdTokens.remote(projectId, clock);
        AccountHub hub = checker == null ? null
                : new AccountHub(store, made, checker, clock, config.trustedProxy(), config.accountOrigins());
        made.accounts(hub);
        log(hub == null ? "accounts-disabled" : "accounts-enabled",
                hub == null ? Map.of("reason", "RELAY_FIREBASE_PROJECT_ID is not set") : Map.of());
        WebSocketUpgradeHandler sockets = WebSocketUpgradeHandler.from(built, container -> {
            made.configure(container);
            if (hub != null) hub.configure(container);
        });
        sockets.setHandler(new Router(web));
        built.setHandler(sockets);
        try {
            built.start();
        } catch (Exception e) {
            made.close();
            if (hub != null) hub.close();
            if (ownPool != null) ownPool.shutdownNow();
            try {
                built.stop();
            } catch (Exception stopFailure) {
                e.addSuppressed(stopFailure);
            }
            throw e;
        }
        server = built;
        connector = bound;
        pairings = made;
        accounts = hub;
        liveTokens = checker;
        ownPushExecutor = ownPool;
        cleaner = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-cleanup");
            thread.setDaemon(true);
            return thread;
        });
        cleaner.scheduleAtFixedRate(this::cleanup, 0, 1, TimeUnit.DAYS);
        log("start", Map.of("port", bound.getLocalPort()));
    }

    /** Two threads and a queue of 256 sends: a wake past that is dropped (the Waker logs it), never run on a socket thread. */
    private static ExecutorService newPushPool() {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(2, 2, 30, TimeUnit.SECONDS, new LinkedBlockingQueue<>(256),
                task -> {
                    Thread thread = new Thread(task, "relay-push");
                    thread.setDaemon(true);
                    return thread;
                });
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    /** The live pairings, for tests; null when stopped. */
    synchronized Pairings pairings() {
        return pairings;
    }

    /**
     * The {@code /health} answer: {@code ok} false only when the database does not answer; {@code accounts} whether
     * the account socket is on; {@code keys} false while Google's signing keys cannot be fetched (sign-ins fail).
     * Reused for {@link #HEALTH_TTL}. Names no account, PC or count.
     */
    private byte[] health() {
        IdTokens checker;
        synchronized (this) {
            checker = liveTokens;
        }
        synchronized (healthLock) {
            Instant now = clock.instant();
            if (health != null && now.isBefore(healthUntil)) return health;
            boolean db = store.reachable();
            Map<String, Object> answer = new LinkedHashMap<>();
            answer.put("ok", db);
            answer.put("v", 1);
            answer.put("db", db);
            answer.put("accounts", checker != null);
            answer.put("keys", checker == null || !checker.keysFailing());
            try {
                health = JSON.writeValueAsBytes(answer);
            } catch (JsonProcessingException e) {
                health = "{\"ok\":false,\"v\":1}".getBytes(StandardCharsets.UTF_8);
            }
            healthUntil = now.plus(HEALTH_TTL);
            return health;
        }
    }

    /** The live account sockets, for tests; null when stopped or when accounts are off. */
    synchronized AccountHub accounts() {
        return accounts;
    }

    /** The port actually bound. */
    public synchronized int port() {
        if (connector == null) throw new IllegalStateException("The relay is not started");
        return connector.getLocalPort();
    }

    @Override
    public synchronized void close() throws Exception {
        if (server == null) return;
        Server stopping = server;
        ScheduledExecutorService stoppingCleaner = cleaner;
        Pairings stoppingPairings = pairings;
        AccountHub stoppingAccounts = accounts;
        ExecutorService stoppingPush = ownPushExecutor;
        ownPushExecutor = null;
        accounts = null;
        liveTokens = null;
        server = null;
        connector = null;
        cleaner = null;
        pairings = null;
        stoppingCleaner.shutdownNow();
        stoppingPairings.close();
        if (stoppingAccounts != null) stoppingAccounts.close();
        if (stoppingPush != null) stoppingPush.shutdownNow();
        stopping.stop();
        log("stop", Map.of());
    }

    /** Deletes the PCs unseen for 90 days. Runs daily; a failure is logged and the next day tries again. */
    void cleanup() {
        try {
            int deleted = store.deleteUnseenSince(clock.instant().minus(UNSEEN_LIMIT));
            log("cleanup", Map.of("deleted", deleted));
        } catch (RuntimeException e) {
            log("cleanup-failed", Map.of("error", e.getClass().getSimpleName()));
        }
    }

    /** One JSON line on stdout: the event, then its fields. Never put a secret or a file's content in {@code fields}. */
    public static void log(String event, Map<String, ?> fields) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("ts", Instant.now().toString());
        line.put("event", event);
        line.putAll(fields);
        try {
            System.out.println(JSON.writeValueAsString(line));
        } catch (JsonProcessingException e) {
            System.out.println("{\"event\":\"log-error\"}");
        }
    }

    /** Routes by path; anything unknown is a 404. */
    private final class Router extends Handler.Abstract {
        private final WebApp web;

        Router(WebApp web) {
            this.web = web;
        }

        @Override
        public boolean handle(Request request, Response response, Callback callback) {
            String path = request.getHttpURI().getPath();
            if (WebApp.owns(path)) {
                web.handle(request, response, callback);
            } else if ("/relay/register".equals(path)) {
                register.handle(request, response, callback);
            } else if ("GET".equals(request.getMethod()) && "/health".equals(path)) {
                response.setStatus(HttpStatus.OK_200);
                response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/json");
                response.write(true, ByteBuffer.wrap(health()), callback);
            } else {
                Response.writeError(request, response, callback, HttpStatus.NOT_FOUND_404);
            }
            return true;
        }
    }
}
