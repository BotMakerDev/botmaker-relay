// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.websocket.api.Callback;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnswersTest {

    /** A socket whose sends never leave until the test says so: a client that does not read. */
    private final List<Callback> pending = new ArrayList<>();
    private final List<String> sent = new ArrayList<>();
    private final BiConsumer<String, Callback> stalled = (text, callback) -> {
        sent.add(text);
        pending.add(callback);
    };

    @Test
    void pastTheCapOfUnsentAnswersTheSocketIsOverrunAndNothingIsSent() {
        Answers answers = new Answers(Pairings.MAX_UNSENT_ANSWERS);
        for (int i = 0; i < Pairings.MAX_UNSENT_ANSWERS; i++) assertTrue(answers.send("a" + i, stalled));
        assertFalse(answers.send("one-too-many", stalled), "the owner closes the socket");
        assertEquals(Pairings.MAX_UNSENT_ANSWERS, sent.size(), "never queued, never blocked");
        assertEquals(Pairings.MAX_UNSENT_ANSWERS, answers.unsent());
    }

    @Test
    void anAnswerThatLeftOrFailedFreesItsPlace() {
        Answers answers = new Answers(2);
        assertTrue(answers.send("a", stalled));
        assertTrue(answers.send("b", stalled));
        assertFalse(answers.send("c", stalled));
        pending.get(0).succeed();
        assertTrue(answers.send("d", stalled));
        pending.get(1).fail(new IllegalStateException("closed"));
        pending.get(2).succeed();
        assertEquals(0, answers.unsent());
    }
}
