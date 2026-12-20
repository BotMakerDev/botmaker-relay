// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.push;

/** The sender when {@code RELAY_FCM_KEY_FILE} is not set: sends nothing. {@code RelayMain} logs that once at start. */
public final class NoPush implements PushSender {

    @Override
    public Result send(String fcmToken) {
        return Result.FAILED;
    }
}
