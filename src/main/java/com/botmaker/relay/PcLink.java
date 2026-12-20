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

/**
 * {@code GET /relay/pc}: a PC's control socket, one per {@code pcId}. The relay tells it {@code incoming{connId}}
 * for each phone; it answers {@code paired} or {@code refused}, and asks {@code wake} to push its phones or
 * {@code forget-push} to drop their registrations. Nothing else crosses it. A text over {@link Pairings#MAX_TEXT}
 * bytes, or texts faster than {@link MessageRate} allows, close it. Public because Jetty calls its listener methods.
 */
public final class PcLink implements Session.Listener.AutoDemanding {

    final String pcId;
    private final Pairings pairings;
    private final MessageRate rate = new MessageRate(System::nanoTime);
    private volatile Session session;

    /** This PC's phones, waiting or paired. Guarded by the lock of {@link Pairings}. */
    final Set<PhoneSocket> phones = new HashSet<>();

    PcLink(Pairings pairings, String pcId) {
        this.pairings = pairings;
        this.pcId = pcId;
    }

    @Override
    public void onWebSocketOpen(Session opened) {
        session = opened;
        // Relay messages are a few dozen bytes; only binary frames on a pipe may be large.
        opened.setMaxTextMessageSize(Pairings.MAX_TEXT);
        pairings.controlOpened(this);
    }

    @Override
    public void onWebSocketText(String message) {
        if (!rate.tryTake()) {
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

    /** Sends {@code message}, then closes. */
    void sendThenClose(RelayMessage message, int status, String reason) {
        Session open = session;
        if (open == null) return;
        open.sendText(message.json(), Callback.from(() -> open.close(status, reason, Callback.NOOP),
                failure -> open.close(status, reason, Callback.NOOP)));
    }
}
