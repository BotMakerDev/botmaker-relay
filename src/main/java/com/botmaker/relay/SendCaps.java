// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * How often the website may send a bot to a PC: {@link #PER_ACCOUNT} sends per account in any rolling hour, and one
 * per PC every {@link #PER_PC_EVERY}. Kept in memory only; a relay restart forgets it.
 */
final class SendCaps {

    static final int PER_ACCOUNT = 10;
    static final Duration ACCOUNT_WINDOW = Duration.ofHours(1);
    static final Duration PER_PC_EVERY = Duration.ofSeconds(30);

    /** A GitHub owner (as core's {@code BotLink}), a slash, a repository name; never {@code .} or {@code ..}. */
    private static final Pattern REPO = Pattern.compile(
            "[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}/(?!\\.{1,2}$)[A-Za-z0-9._-]{1,100}");

    // Guarded by this.
    private final Map<String, Deque<Instant>> byAccount = new HashMap<>();
    private final Map<String, Instant> byPc = new HashMap<>();

    /** Whether {@code repo} has the shape of a catalog bot's {@code owner/name}. */
    static boolean isRepo(String repo) {
        return repo != null && REPO.matcher(repo).matches();
    }

    /** Takes one send for {@code uid} to {@code pcId} at {@code now}; false, taking nothing, when either cap is full. */
    synchronized boolean tryTake(String uid, String pcId, Instant now) {
        Instant last = byPc.get(pcId);
        if (last != null && now.isBefore(last.plus(PER_PC_EVERY))) return false;
        Deque<Instant> sent = byAccount.computeIfAbsent(uid, k -> new ArrayDeque<>());
        drop(sent, now);
        if (sent.size() >= PER_ACCOUNT) return false;
        sent.addLast(now);
        byPc.put(pcId, now);
        return true;
    }

    /** Forgets what no cap needs any more (the hub's sweep). */
    synchronized void sweep(Instant now) {
        byPc.values().removeIf(at -> !now.isBefore(at.plus(PER_PC_EVERY)));
        byAccount.values().removeIf(sent -> {
            drop(sent, now);
            return sent.isEmpty();
        });
    }

    private static void drop(Deque<Instant> sent, Instant now) {
        while (!sent.isEmpty() && !now.isBefore(sent.peekFirst().plus(ACCOUNT_WINDOW))) sent.removeFirst();
    }
}
