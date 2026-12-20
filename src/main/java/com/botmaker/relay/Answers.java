// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

/**
 * One socket's relay answers ({@code push-ack}, {@code push-nack}) on their way out. Each send counts until its
 * callback says it left (or failed); past {@code max} unsent the socket is overrun, and its owner closes it. Never
 * blocks and never queues: the count is the only state.
 */
final class Answers {

    private final int max;
    private final AtomicInteger unsent = new AtomicInteger();

    Answers(int max) {
        this.max = max;
    }

    /**
     * Sends {@code text} through {@code send} (the socket's {@code sendText}); false, and nothing sent, when {@code max}
     * answers are already unsent: the caller closes the socket.
     */
    boolean send(String text, BiConsumer<String, Callback> send) {
        if (unsent.incrementAndGet() > max) {
            unsent.decrementAndGet();
            return false;
        }
        send.accept(text, Callback.from(unsent::decrementAndGet, failure -> unsent.decrementAndGet()));
        return true;
    }

    /** Answers sent and not yet off the socket; for tests. */
    int unsent() {
        return unsent.get();
    }
}
