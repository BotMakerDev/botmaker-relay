// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.push;

/** Sends the one fixed "a run is waiting" notification to one phone. */
public interface PushSender {

    /** What happened to one send. */
    enum Result {
        /** FCM accepted it. */
        SENT,
        /** FCM says the token is dead: forget it. */
        GONE,
        /** Anything else (network, timeout, FCM error, no key): the token stays, the next wake tries again. */
        FAILED
    }

    /** Sends to one FCM token. Blocks; never throws for a send that fails. */
    Result send(String fcmToken);
}
