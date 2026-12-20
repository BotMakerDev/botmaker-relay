// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The relay's one embedded Jetty instance. It binds {@code 127.0.0.1} only: the public side is a reverse proxy
 * (Cloudflare Tunnel, Caddy) on the same machine. It answers {@code GET /health} and {@code POST /relay/register},
 * and upgrades the PC and phone sockets ({@link Pairings}). A daily task deletes the PCs unseen for 90 days.
 */
public final class RelayServer implements AutoCloseable {

    private static final String HOST = "127.0.0.1";
    private static final byte[] HEALTH = "{\"ok\":true,\"v\":1}".getBytes(StandardCharsets.UTF_8);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Duration UNSEEN_LIMIT = Duration.ofDays(90);

    private final RelayConfig config;
    private final Store store;
    private final Clock clock;
    private final Pairings.Timing timing;
    private final Pairings.Caps caps;
    private final RegisterHandler register;
    private Server server;
    private ServerConnector connector;
    private ScheduledExecutorService cleaner;
    private Pairings pairings;

    public RelayServer(RelayConfig config, Store store) {
        this(config, store, Clock.systemUTC(), Pairings.Timing.DEFAULT);
    }

    RelayServer(RelayConfig config, Store store, Clock clock) {
        this(config, store, clock, Pairings.Timing.DEFAULT);
    }

    /**
     * The clock drives the per-address limits and the 90-day cutoff; tests pass one they move by hand, and shorter
     * socket timings.
     */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing) {
        this(config, store, clock, timing, Pairings.Caps.of(config.totalMbit()));
    }

    /** As above, with the bandwidth caps given too (tests use small ones). */
    RelayServer(RelayConfig config, Store store, Clock clock, Pairings.Timing timing, Pairings.Caps caps) {
        this.config = config;
        this.store = store;
        this.clock = clock;
        this.timing = timing;
        this.caps = caps;
        this.register = new RegisterHandler(store, config.trustedProxy(), clock);
    }

    /** Starts listening on {@code config.port()}; port 0 picks a free one, which {@link #port()} then reports. */
    public synchronized void start() throws Exception {
        if (server != null) return;
        Server built = new Server();
        ServerConnector bound = new ServerConnector(built);
        bound.setHost(HOST);
        bound.setPort(config.port());
        built.addConnector(bound);
        Pairings made = new Pairings(store, clock, timing, caps, config.trustedProxy());
        WebSocketUpgradeHandler sockets = WebSocketUpgradeHandler.from(built, made::configure);
        sockets.setHandler(new Router());
        built.setHandler(sockets);
        try {
            built.start();
        } catch (Exception e) {
            made.close();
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
        cleaner = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "relay-cleanup");
            thread.setDaemon(true);
            return thread;
        });
        cleaner.scheduleAtFixedRate(this::cleanup, 0, 1, TimeUnit.DAYS);
        log("start", Map.of("port", bound.getLocalPort()));
    }

    /** The live pairings, for tests; null when stopped. */
    synchronized Pairings pairings() {
        return pairings;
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
        server = null;
        connector = null;
        cleaner = null;
        pairings = null;
        stoppingCleaner.shutdownNow();
        stoppingPairings.close();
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
    static void log(String event, Map<String, ?> fields) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("ts", java.time.Instant.now().toString());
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
        @Override
        public boolean handle(Request request, Response response, Callback callback) {
            String path = request.getHttpURI().getPath();
            if ("/relay/register".equals(path)) {
                register.handle(request, response, callback);
            } else if ("GET".equals(request.getMethod()) && "/health".equals(path)) {
                response.setStatus(HttpStatus.OK_200);
                response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/json");
                response.write(true, ByteBuffer.wrap(HEALTH), callback);
            } else {
                Response.writeError(request, response, callback, HttpStatus.NOT_FOUND_404);
            }
            return true;
        }
    }
}
