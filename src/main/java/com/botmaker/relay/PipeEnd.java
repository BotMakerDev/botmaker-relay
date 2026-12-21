// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One end of a phone-to-PC pipe: a {@link PhoneSocket} or a {@link DataSocket}. A binary frame is ciphertext and
 * goes to the other end unread, byte for byte. A text frame is a relay message: one {@code hello} crosses (it carries
 * the end's key salt; a second one closes the end), every other text stays here. Closing either end closes the other ({@link Pairings}).
 * Public, like its two kinds, because Jetty calls the listener methods.
 */
public abstract sealed class PipeEnd implements Session.Listener permits PhoneSocket, DataSocket {

    protected final Pairings pairings;
    final String pcId;
    private volatile Session session;
    private volatile PipeEnd peer;
    private final AtomicBoolean helloSeen = new AtomicBoolean();
    private final MessageRate rate = new MessageRate(System::nanoTime);

    PipeEnd(Pairings pairings, String pcId) {
        this.pairings = pairings;
        this.pcId = pcId;
    }

    /** Called once the socket is open. */
    abstract void opened();

    @Override
    public final void onWebSocketOpen(Session opened) {
        session = opened;
        // A text is a relay message (a hello, a push token): small. Binary frames keep the container's 4 MiB.
        opened.setMaxTextMessageSize(Pairings.MAX_TEXT);
        opened();
        opened.demand();
    }

    // Demand is explicit, not automatic: an auto-demanding listener is read from again as soon as its method returns,
    // whether or not the callback completed, so nothing would hold the sender back. Here the next event comes only
    // once the frame is dealt with: the peer took it and its bandwidth delay passed.
    @Override
    public final void onWebSocketBinary(ByteBuffer payload, Callback callback) {
        handleBinary(payload, callback, this::demand);
    }

    @Override
    public final void onWebSocketText(String message) {
        if (closing) {                                  // read on and drop, so the close completes
            demand();
            return;
        }
        if (!rate.tryTake()) {
            RelayServer.log("flood-closed", Map.of("pcId", pcId, "socket", getClass().getSimpleName()));
            close(StatusCode.POLICY_VIOLATION, "Too many messages");
            demand();                                   // read on, so the close completes at once
            return;
        }
        try {
            handleText(message);
        } finally {
            demand();
        }
    }

    private void demand() {
        Session open = session;
        if (open != null) open.demand();
    }

    /**
     * A binary frame arrived: forwards it. {@code callback} (the frame's buffer) completes as soon as the peer took
     * the frame; {@code next}, which lets the next frame be read, runs exactly once, after the bandwidth delay too.
     */
    void handleBinary(ByteBuffer payload, Callback callback, Runnable next) {
        PipeEnd to = peer;
        if (to == null) {
            callback.succeed();
            next.run();
            return;
        }
        // A slow peer, or a sender over its cap, slows the sender. A failed send means the peer is closing, which
        // closes this end too; the frame is dropped quietly.
        long start = System.nanoTime();
        long delay = pace(payload.remaining());
        to.sendBinary(payload, Callback.from(() -> {
            callback.succeed();
            long left = delay - (System.nanoTime() - start);
            if (left > 0) {
                pairings.later(next, left);
            } else {
                next.run();
            }
        }, failure -> {
            callback.succeed();
            next.run();
        }));
    }

    /**
     * Charges a frame of {@code bytes} that this end received to its bandwidth caps and answers how long the next
     * frame must wait, in nanoseconds. No cap by default.
     */
    long pace(int bytes) {
        return 0;
    }

    /** A text frame arrived: a hello crosses, anything else stays here. */
    void handleText(String message) {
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

    /** Sends {@code message}; {@code callback} hears when it left the socket, or that it could not. */
    void sendText(String message, Callback callback) {
        Session open = session;
        if (open == null) callback.fail(new IllegalStateException("not open"));
        else open.sendText(message, callback);
    }

    /** Sends {@code message}, then closes. */
    void sendThenClose(String message, int status, String reason) {
        Session open = session;
        if (open == null) return;
        open.sendText(message, Callback.from(() -> close(status, reason), failure -> close(status, reason)));
    }

    /**
     * Set once the relay closes the socket: a second close while the first is under way (a flood keeps arriving)
     * could end the connection without its close frame, which the peer reads as 1006.
     */
    private volatile boolean closing;

    void close(int status, String reason) {
        closing = true;
        Session open = session;
        if (open != null && open.isOpen()) open.close(status, reason, Callback.NOOP);
    }
}
