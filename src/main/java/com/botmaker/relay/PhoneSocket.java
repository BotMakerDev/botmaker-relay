// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.StatusCode;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ScheduledFuture;

/**
 * {@code GET /relay/phone/{pcId}}: a phone asking for its PC. Until the PC opens the matching {@link DataSocket},
 * the phone's frames are held here (its {@code hello}, its first ciphertext), up to {@link #EARLY_LIMIT} bytes;
 * {@link #attach} sends them on in order, after which frames go straight through.
 */
public final class PhoneSocket extends PipeEnd {

    /** What a phone may send before its PC answers. */
    static final int EARLY_LIMIT = 1024 * 1024;

    /** The client address, for the per-address limits. */
    final String ip;

    // Set and read by Pairings under its lock.
    String connId;
    PcLink link;
    DataSocket data;
    ScheduledFuture<?> timeout;

    /** True once the PC confirmed this phone ({@code paired} was sent to it); only then is a push token accepted. */
    volatile boolean paired;

    /** The relay's answers to this phone's push changes not yet sent. */
    private final Answers answers = new Answers(Pairings.MAX_UNSENT_ANSWERS);

    /**
     * Sends a relay answer to the phone, in clear (it is the relay's own, like {@code paired}). A phone that lets
     * {@link Pairings#MAX_UNSENT_ANSWERS} pile up unread is closed with 1013; the app reconnects.
     */
    void answer(RelayMessage message) {
        if (!answers.send(message.json(), this::sendText)) {
            close(StatusCode.TRY_AGAIN_LATER, "Too many unread answers");
        }
    }

    /** The frames held until {@link #attach}: {@code String} for a hello, {@code byte[]} for ciphertext; then null. */
    private List<Object> early = new ArrayList<>();
    private long earlyBytes;
    private boolean overflowed;

    PhoneSocket(Pairings pairings, String pcId, String ip) {
        super(pairings, pcId);
        this.ip = ip;
    }

    @Override
    void opened() {
        pairings.phoneOpened(this);
    }

    @Override
    void handleBinary(ByteBuffer payload, Callback callback, Runnable next) {
        synchronized (this) {
            if (early != null) {
                byte[] copy = new byte[payload.remaining()];
                payload.get(copy);
                hold(copy, copy.length);
                callback.succeed();
                next.run();
                return;
            }
        }
        super.handleBinary(payload, callback, next);
    }

    @Override
    void handleText(String message) {
        // A push token is the relay's business, never forwarded; before paired it is dropped.
        RelayMessage parsed = RelayMessage.parse(message).orElse(null);
        if (parsed instanceof RelayMessage.RegisterPush push) {
            if (paired) pairings.registerPush(this, push.token());
            return;
        }
        if (parsed instanceof RelayMessage.UnregisterPush gone) {
            if (paired) pairings.unregisterPush(this, gone.token());
            return;
        }
        synchronized (this) {
            if (early != null) {
                if (isHello(message) && firstHello()) {
                    hold(message, message.getBytes(StandardCharsets.UTF_8).length);
                }
                return;
            }
        }
        super.handleText(message);
    }

    /** The PC's data socket is open: sends what was held, in order, then lets frames through. */
    synchronized void attach(DataSocket to) {
        setPeer(to);
        if (early == null) return;
        for (Object frame : early) {
            if (frame instanceof byte[] bytes) {
                to.sendBinary(ByteBuffer.wrap(bytes), Callback.NOOP);
            } else {
                to.sendText((String) frame);
            }
        }
        early = null;
    }

    private void hold(Object frame, int size) {
        if (overflowed) return;
        earlyBytes += size;
        if (earlyBytes > EARLY_LIMIT) {
            overflowed = true;
            early.clear();
            close(StatusCode.MESSAGE_TOO_LARGE, "Too much sent before the PC answered");
            return;
        }
        early.add(frame);
    }
}
