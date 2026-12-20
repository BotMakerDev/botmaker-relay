// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.server.Request;

import java.util.List;

/**
 * Who a request is from. The relay sits behind one reverse proxy (Cloudflare Tunnel, Caddy) on its own machine, which
 * appends the real client to {@code X-Forwarded-For}. That header is believed only when the TCP peer is the trusted
 * proxy, and only its last hop, the one the proxy wrote: earlier hops are whatever the client sent.
 */
final class ClientIp {

    private ClientIp() {
    }

    static String of(Request request, String trustedProxy) {
        return of(Request.getRemoteAddr(request), request.getHeaders().getValuesList(HttpHeader.X_FORWARDED_FOR),
                trustedProxy);
    }

    /** {@code forwardedFor} holds the values of every {@code X-Forwarded-For} header line, in order. */
    static String of(String peer, List<String> forwardedFor, String trustedProxy) {
        if (!peer.equals(trustedProxy) || forwardedFor.isEmpty()) return peer;
        String lastLine = forwardedFor.get(forwardedFor.size() - 1);
        String lastHop = lastLine.substring(lastLine.lastIndexOf(',') + 1).trim();
        return lastHop.isEmpty() ? peer : lastHop;
    }
}
