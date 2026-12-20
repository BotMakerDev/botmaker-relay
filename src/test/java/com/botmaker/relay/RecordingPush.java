// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.push.PushSender;

import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertNotNull;

/** A {@link PushSender} for tests: records each token it is asked to send to, answers what it was told to. */
final class RecordingPush implements PushSender {

    private final BlockingQueue<String> sent = new LinkedBlockingQueue<>();
    private final Map<String, Result> answers = new ConcurrentHashMap<>();
    private final Map<String, RuntimeException> failures = new ConcurrentHashMap<>();

    /** What {@code send(token)} answers; {@link Result#SENT} unless set. */
    void answer(String token, Result result) {
        answers.put(token, result);
    }

    /** {@code send(token)} throws {@code failure}. */
    void fail(String token, RuntimeException failure) {
        failures.put(token, failure);
    }

    @Override
    public Result send(String fcmToken) {
        sent.add(fcmToken);
        RuntimeException failure = failures.get(fcmToken);
        if (failure != null) throw failure;
        return answers.getOrDefault(fcmToken, Result.SENT);
    }

    /** The next token sent to; waits up to 5 s. */
    String next() throws InterruptedException {
        String token = sent.poll(5, TimeUnit.SECONDS);
        assertNotNull(token, "nothing was sent");
        return token;
    }

    /** How many sends are waiting to be read. */
    int pending() {
        return sent.size();
    }
}
