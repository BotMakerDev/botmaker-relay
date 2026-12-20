// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The relay's one embedded Jetty instance. It binds {@code 127.0.0.1} only: the public side is a reverse proxy
 * (Cloudflare Tunnel, Caddy) on the same machine. For now it answers {@code GET /health}; the sockets come later.
 */
public final class RelayServer implements AutoCloseable {

    private static final String HOST = "127.0.0.1";
    private static final byte[] HEALTH = "{\"ok\":true,\"v\":1}".getBytes(StandardCharsets.UTF_8);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final RelayConfig config;
    private Server server;
    private ServerConnector connector;

    public RelayServer(RelayConfig config) {
        this.config = config;
    }

    /** Starts listening on {@code config.port()}; port 0 picks a free one, which {@link #port()} then reports. */
    public synchronized void start() throws Exception {
        if (server != null) return;
        Server built = new Server();
        ServerConnector bound = new ServerConnector(built);
        bound.setHost(HOST);
        bound.setPort(config.port());
        built.addConnector(bound);
        built.setHandler(new Router());
        try {
            built.start();
        } catch (Exception e) {
            built.stop();
            throw e;
        }
        server = built;
        connector = bound;
        log("start", Map.of("port", bound.getLocalPort()));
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
        server = null;
        connector = null;
        stopping.stop();
        log("stop", Map.of());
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
    private static final class Router extends Handler.Abstract {
        @Override
        public boolean handle(Request request, Response response, Callback callback) {
            String path = request.getHttpURI().getPath();
            if ("GET".equals(request.getMethod()) && "/health".equals(path)) {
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
