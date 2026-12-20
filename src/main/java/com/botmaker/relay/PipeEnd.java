// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One end of a phone-to-PC pipe: a {@link PhoneSocket} or a {@link DataSocket}. A binary frame is ciphertext and
 * goes to the other end unread, byte for byte. A text frame is a relay message: one {@code hello} crosses (it carries
 * the end's key salt; a second one closes the end), every other text stays here. Closing either end closes the other ({@link Pairings}).
 * Public, like its two kinds, because Jetty calls the listener methods.
 */
public abstract sealed class PipeEnd implements Session.Listener.AutoDemanding permits PhoneSocket, DataSocket {

    protected final Pairings pairings;
    final String pcId;
    private volatile Session session;
    private volatile PipeEnd peer;
    private final AtomicBoolean helloSeen = new AtomicBoolean();

    PipeEnd(Pairings pairings, String pcId) {
        this.pairings = pairings;
        this.pcId = pcId;
    }

    /** Called once the socket is open. */
    abstract void opened();

    @Override
    public final void onWebSocketOpen(Session opened) {
        session = opened;
        opened();
    }

    @Override
    public void onWebSocketBinary(ByteBuffer payload, Callback callback) {
        PipeEnd to = peer;
        if (to == null) {
            callback.succeed();
            return;
        }
        // The frame is read from the socket again only once the peer took it: a slow peer slows the sender.
        // A failed send means the peer is closing, which closes this end too; the frame is dropped quietly.
        to.sendBinary(payload, Callback.from(callback::succeed, failure -> callback.succeed()));
    }

    @Override
    public void onWebSocketText(String message) {
        if (isHello(message) && firstHello()) {
            PipeEnd to = peer;
            if (to != null) to.sendText(message);
        }
    }

    /**
     * True for this end's first {@code hello}. A second one closes this end with 1008 (and so the pair): a text is
     * forwarded without flow control, so one per end is all a pipe may carry.
     */
    boolean firstHello() {
        if (!helloSeen.compareAndSet(false, true)) {
            close(StatusCode.POLICY_VIOLATION, "One hello per end");
            return false;
        }
        return true;
    }

    @Override
    public final void onWebSocketClose(int status, String reason, Callback callback) {
        pairings.closed(this);
        callback.succeed();
    }

    @Override
    public final void onWebSocketError(Throwable cause) {
        pairings.closed(this);
    }

    static boolean isHello(String message) {
        return RelayMessage.parse(message).orElse(null) instanceof RelayMessage.Hello;
    }

    void setPeer(PipeEnd to) {
        peer = to;
    }

    void sendBinary(ByteBuffer payload, Callback callback) {
        Session open = session;
        if (open == null) {
            callback.fail(new IllegalStateException("not open"));
            return;
        }
        open.sendBinary(payload, callback);
    }

    void sendText(String message) {
        Session open = session;
        if (open != null) open.sendText(message, Callback.NOOP);
    }

    /** Sends {@code message}, then closes. */
    void sendThenClose(String message, int status, String reason) {
        Session open = session;
        if (open == null) return;
        open.sendText(message, Callback.from(() -> close(status, reason), failure -> close(status, reason)));
    }

    void close(int status, String reason) {
        Session open = session;
        if (open != null && open.isOpen()) open.close(status, reason, Callback.NOOP);
    }
}
