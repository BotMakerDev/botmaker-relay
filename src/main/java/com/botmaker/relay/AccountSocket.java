// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@code GET /relay/account}: a signed-in phone's account socket. Its first text must be {@code auth} with a Firebase
 * ID token, within {@link AccountHub#AUTH_WAIT}; from then on the socket speaks for that token's {@code uid} only, and,
 * once it proved a device key after {@code register-device} or {@code hello-device}, for that one device of the
 * account. Every handler
 * takes the uid from here, never from a message. A text over {@link Pairings#MAX_TEXT} bytes, texts faster than
 * {@link MessageRate} allows, a binary frame, or any message before {@code auth} close it. The work a message asks
 * for runs on {@link AccountHub}'s store threads, in the order the phone sent it. Public because Jetty calls its
 * listener methods.
 */
public final class AccountSocket implements Session.Listener.AutoDemanding {

    private static final AtomicInteger NEXT = new AtomicInteger();

    private final AccountHub hub;
    /** This socket's store-thread key: its messages run one after the other, in order. */
    final String key = "account-" + NEXT.incrementAndGet();
    final Instant opened;
    private final MessageRate rate = new MessageRate(System::nanoTime);
    private final Answers answers = new Answers(Pairings.MAX_UNSENT_ANSWERS);
    /** Store calls this socket has queued or running, at most {@link AccountHub#MAX_IN_FLIGHT}. */
    final AtomicInteger inFlight = new AtomicInteger();
    private volatile Session session;
    /** Read on Jetty's thread only (one text at a time per socket). */
    private boolean authSent;

    /** The verified account; null until {@code auth} passed. Set on the store thread, under the hub's lock. */
    volatile String uid;
    /** When the last token the phone sent expires. */
    volatile Instant expires;
    /** When the user last signed in, from the last token verified on this socket. */
    volatile Instant authTime;
    /**
     * The account's device this socket is; null until it proved that device's key (after {@code register-device} or
     * {@code hello-device}). Every device-scoped message is refused while it is null.
     */
    volatile String deviceId;
    /** Order in which sockets proved their device; the newest gets a device's sealed pairings. */
    volatile long provedSeq;
    /**
     * The outstanding device challenge, or null. Single use: taken (set back to null) by the first
     * {@code device-proof}. Read and written on this socket's store thread only.
     */
    volatile AccountHub.PendingProof proof;
    /** True once closed; guarded by the hub's lock, so a late {@code auth} cannot register a dead socket. */
    boolean gone;

    AccountSocket(AccountHub hub, Instant opened) {
        this.hub = hub;
        this.opened = opened;
    }

    @Override
    public void onWebSocketOpen(Session opened) {
        session = opened;
        opened.setMaxTextMessageSize(Pairings.MAX_TEXT);
        hub.opened(this);
    }

    @Override
    public void onWebSocketText(String text) {
        if (closing) return;                            // read on and drop, so the close completes
        if (!rate.tryTake()) {
            RelayServer.log("flood-closed", Map.of("socket", "account"));
            close(StatusCode.POLICY_VIOLATION, "Too many messages");
            return;
        }
        RelayMessage message = RelayMessage.parse(text).orElse(null);
        if (!authSent) {
            if (!(message instanceof RelayMessage.Auth auth)) {
                close(StatusCode.POLICY_VIOLATION, "Sign in first");
                return;
            }
            authSent = true;
            hub.auth(this, auth.idToken());
            return;
        }
        if (message instanceof RelayMessage.Auth) {
            close(StatusCode.POLICY_VIOLATION, "Signed in already");
            return;
        }
        hub.handle(this, message);
    }

    @Override
    public void onWebSocketBinary(ByteBuffer payload, Callback callback) {
        callback.succeed();
        close(StatusCode.POLICY_VIOLATION, "Text only");
    }

    @Override
    public void onWebSocketClose(int status, String reason, Callback callback) {
        hub.closed(this);
        callback.succeed();
    }

    @Override
    public void onWebSocketError(Throwable cause) {
        hub.closed(this);
    }

    /**
     * Sends a relay message. A phone that lets {@link Pairings#MAX_UNSENT_ANSWERS} pile up unread is closed with
     * 1013; it reconnects.
     */
    void send(RelayMessage message) {
        Session open = session;
        if (open == null || closing) return;
        if (!answers.send(message.json(), open::sendText)) {
            close(StatusCode.TRY_AGAIN_LATER, "Too many unread answers");
        }
    }

    /** Set once the relay closes the socket: nothing more is sent or handled. */
    private volatile boolean closing;

    void close(int status, String reason) {
        closing = true;
        Session open = session;
        if (open != null && open.isOpen()) open.close(status, reason, Callback.NOOP);
    }
}
