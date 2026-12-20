// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.push;

import com.botmaker.relay.RelayServer;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/** The sender when {@code RELAY_FCM_KEY_FILE} is not set: sends nothing, says so once. */
public final class NoPush implements PushSender {

    private final AtomicBoolean told = new AtomicBoolean();

    @Override
    public Result send(String fcmToken) {
        if (told.compareAndSet(false, true)) {
            RelayServer.log("push-disabled", Map.of("reason", "RELAY_FCM_KEY_FILE is not set"));
        }
        return Result.FAILED;
    }
}
