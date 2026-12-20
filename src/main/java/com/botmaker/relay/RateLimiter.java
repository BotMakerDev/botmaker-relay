// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/**
 * At most {@code limit} accepted tries per client inside a rolling {@code window}. A refused try is not counted.
 * A client is its address, or for IPv6 its {@code /64}: one home or one server holds a whole {@code /64}, so
 * counting single IPv6 addresses would count nothing. Once a window, every key with no try left in it is
 * dropped, so the map holds only the clients of the last two windows.
 */
final class RateLimiter {

    private final int limit;
    private final Duration window;
    private final Clock clock;
    private final Map<String, Deque<Instant>> tries = new HashMap<>();
    private Instant nextSweep;

    RateLimiter(int limit, Duration window, Clock clock) {
        this.limit = limit;
        this.window = window;
        this.clock = clock;
        this.nextSweep = clock.instant().plus(window);
    }

    synchronized boolean tryAcquire(String address) {
        Instant now = clock.instant();
        Instant oldest = now.minus(window);
        if (!now.isBefore(nextSweep)) {
            tries.values().removeIf(d -> !d.peekLast().isAfter(oldest));
            nextSweep = now.plus(window);
        }
        Deque<Instant> mine = tries.computeIfAbsent(key(address), k -> new ArrayDeque<>());
        while (!mine.isEmpty() && !mine.peekFirst().isAfter(oldest)) mine.pollFirst();
        if (mine.size() >= limit) return false;
        mine.addLast(now);
        return true;
    }

    /** How many clients are tracked. */
    synchronized int size() {
        return tries.size();
    }

    /**
     * The client an address counts as: an IPv6 address by its {@code /64} ({@code 2001:db8:1:2::/64}), anything
     * else as it is. Only a literal is parsed, never a name, so this does no DNS lookup.
     */
    static String key(String address) {
        if (address.indexOf(':') < 0) return address;
        InetAddress parsed;
        try {
            parsed = InetAddress.ofLiteral(address);
        } catch (IllegalArgumentException e) {
            return address;
        }
        if (!(parsed instanceof Inet6Address)) return parsed.getHostAddress();
        byte[] bytes = parsed.getAddress();
        StringBuilder out = new StringBuilder();
        for (int group = 0; group < 4; group++) {
            int value = ((bytes[2 * group] & 0xFF) << 8) | (bytes[2 * group + 1] & 0xFF);
            out.append(Integer.toHexString(value)).append(':');
        }
        return out.append(":/64").toString();
    }
}
