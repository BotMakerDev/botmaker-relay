// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;

import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@code GET /relay/pc}: a PC's control socket, one per {@code pcId}. The relay tells it {@code incoming{connId}}
 * for each phone; it answers {@code paired} or {@code refused}, and asks {@code wake} to push its phones or
 * {@code forget-push} to drop their registrations. With accounts, the PC also sends {@code claim}, {@code release},
 * {@code join-open}, {@code approve}, {@code refuse}, {@code device-approved} and {@code rekeyed}, and hears
 * {@code claimed}, {@code claim-refused}, {@code join-request}, {@code join-reveal}, {@code error} and
 * {@code rekey-due}. Nothing else crosses it. A text over
 * {@link #MAX_TEXT} bytes, or texts faster than {@link MessageRate} allows, close it. Public because Jetty calls its
 * listener methods.
 */
public final class PcLink implements Session.Listener.AutoDemanding {

    /**
     * A text frame's cap on the control socket: room for a {@code rekeyed} with a sealed pairing for each of an
     * account's devices, at their cap; every other message is a few dozen bytes.
     */
    static final int MAX_TEXT = RelayMessage.MAX_REKEYED * (RelayMessage.MAX_SEALED + 64) + 1024;
    /** Account messages of this PC queued or running at once, at most; past it the socket closes (1013). */
    static final int MAX_ACCOUNT_IN_FLIGHT = 8;

    final String pcId;
    private final Pairings pairings;
    private final MessageRate rate = new MessageRate(System::nanoTime);
    private volatile Session session;
    /** Set once a flood closed the socket: what still arrives is dropped, never closed on again. */
    private volatile boolean flooded;

    /** This PC's phones, waiting or paired. Guarded by the lock of {@link Pairings}. */
    final Set<PhoneSocket> phones = new HashSet<>();

    /**
     * The re-key gate: true while the PC must re-key; no phone socket reaches it then (they are told {@code busy}).
     * Guarded by the lock of {@link Pairings}.
     */
    boolean rekeyDue;
    /** Bumped each time the gate closes, so a re-key read before it cannot open it again. Guarded likewise. */
    long gateEpoch;
    /** {@code rekey-due} messages sent and not yet answered {@code rekeyed}. */
    final AtomicInteger rekeyAsked = new AtomicInteger();
    /** Account messages queued or running. */
    final AtomicInteger accountInFlight = new AtomicInteger();
    /** Set once the socket closed; read under the lock of {@link AccountHub}, so no join it opens outlives it. */
    volatile boolean closed;

    PcLink(Pairings pairings, String pcId, boolean rekeyDue) {
        this.pairings = pairings;
        this.pcId = pcId;
        this.rekeyDue = rekeyDue;
    }

    @Override
    public void onWebSocketOpen(Session opened) {
        session = opened;
        // Relay messages are a few dozen bytes, a rekeyed a few KiB; only binary frames on a pipe may be large.
        opened.setMaxTextMessageSize(MAX_TEXT);
        pairings.controlOpened(this);
    }

    @Override
    public void onWebSocketText(String message) {
        if (flooded) return;                            // read on and drop, so the close completes
        if (!rate.tryTake()) {
            flooded = true;
            RelayServer.log("flood-closed", Map.of("pcId", pcId, "socket", "control"));
            Session open = session;
            if (open != null) open.close(StatusCode.POLICY_VIOLATION, "Too many messages", Callback.NOOP);
            return;
        }
        switch (RelayMessage.parse(message).orElse(null)) {
            case RelayMessage.Paired paired -> pairings.paired(this, paired.connId());
            case RelayMessage.Refused refused -> pairings.refused(this, refused.connId());
            case RelayMessage.Wake wake -> pairings.wake(this);
            case RelayMessage.ForgetPush forget -> pairings.forgetPush(this);
            case RelayMessage.Claim m -> pairings.account(this, "claim", m);
            case RelayMessage.Release m -> pairings.account(this, "release", m);
            case RelayMessage.JoinOpen m -> pairings.account(this, "join-open", m);
            case RelayMessage.Approve m -> pairings.account(this, "approve", m);
            case RelayMessage.Refuse m -> pairings.account(this, "refuse", m);
            case RelayMessage.DeviceApproved m -> pairings.account(this, "device-approved", m);
            case RelayMessage.Rekeyed m -> pairings.account(this, "rekeyed", m);
            case null, default -> {
            }
        }
    }

    @Override
    public void onWebSocketBinary(ByteBuffer payload, Callback callback) {
        callback.succeed();
    }

    @Override
    public void onWebSocketClose(int status, String reason, Callback callback) {
        pairings.controlClosed(this);
        callback.succeed();
    }

    @Override
    public void onWebSocketError(Throwable cause) {
        pairings.controlClosed(this);
    }

    void send(RelayMessage message) {
        Session open = session;
        if (open != null) open.sendText(message.json(), Callback.NOOP);
    }

    /** The relay's answers to this PC's push changes not yet sent. */
    private final Answers answers = new Answers(Pairings.MAX_UNSENT_ANSWERS);

    /**
     * Sends a relay answer ({@code push-ack}, {@code push-nack}) to the PC. A PC that lets
     * {@link Pairings#MAX_UNSENT_ANSWERS} pile up unread is closed with 1013; it reconnects.
     */
    void answer(RelayMessage message) {
        Session open = session;
        if (open == null) return;
        if (!answers.send(message.json(), open::sendText)) {
            open.close(StatusCode.TRY_AGAIN_LATER, "Too many unread answers", Callback.NOOP);
        }
    }

    /** Closes the control socket; the PC reconnects. */
    void close(int status, String reason) {
        Session open = session;
        if (open != null) open.close(status, reason, Callback.NOOP);
    }

    /** Sends {@code message}, then closes. */
    void sendThenClose(RelayMessage message, int status, String reason) {
        Session open = session;
        if (open == null) return;
        open.sendText(message.json(), Callback.from(() -> open.close(status, reason, Callback.NOOP),
                failure -> open.close(status, reason, Callback.NOOP)));
    }
}
