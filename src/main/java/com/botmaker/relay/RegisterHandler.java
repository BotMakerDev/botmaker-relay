// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.Store;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code POST /relay/register}: makes a {@code pcId} and a {@code pcSecret}, stores the secret's hash, answers
 * with both. This is the only time the secret exists on the relay; it is never logged. Five registrations per client
 * address per rolling hour.
 */
final class RegisterHandler {

    static final int LIMIT_PER_HOUR = 5;

    private static final ObjectMapper JSON = new ObjectMapper();

    private final Store store;
    private final String trustedProxy;
    private final RateLimiter limiter;

    RegisterHandler(Store store, String trustedProxy, Clock clock) {
        this.store = store;
        this.trustedProxy = trustedProxy;
        this.limiter = new RateLimiter(LIMIT_PER_HOUR, Duration.ofHours(1), clock);
    }

    void handle(Request request, Response response, Callback callback) {
        if (!"POST".equals(request.getMethod())) {
            response.getHeaders().put(HttpHeader.ALLOW, "POST");
            Response.writeError(request, response, callback, HttpStatus.METHOD_NOT_ALLOWED_405);
            return;
        }
        if (!limiter.tryAcquire(ClientIp.of(request, trustedProxy))) {
            Response.writeError(request, response, callback, HttpStatus.TOO_MANY_REQUESTS_429);
            return;
        }
        String pcId = Ids.pcId();
        String pcSecret = Ids.secret();
        try {
            store.addPc(pcId, Ids.hash(pcSecret));
            Map<String, String> body = new LinkedHashMap<>();
            body.put("pcId", pcId);
            body.put("pcSecret", pcSecret);
            byte[] bytes = JSON.writeValueAsBytes(body);
            response.setStatus(HttpStatus.OK_200);
            response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/json");
            response.getHeaders().put(HttpHeader.CACHE_CONTROL, "no-store");
            response.write(true, ByteBuffer.wrap(bytes), callback);
            RelayServer.log("register", Map.of("pcId", pcId));
        } catch (Exception e) {
            // The message and the cause's class only: nothing that was being registered.
            RelayServer.log("register-failed", Map.of("error", e.getClass().getSimpleName()));
            Response.writeError(request, response, callback, HttpStatus.INTERNAL_SERVER_ERROR_500);
        }
    }
}
