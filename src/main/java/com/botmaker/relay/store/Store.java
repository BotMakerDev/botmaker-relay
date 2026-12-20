// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import java.time.Instant;
import java.util.List;

/**
 * What the relay keeps: the PCs that registered (a hash of each one's secret, never the secret) and the phones'
 * push tokens. Nothing else is stored. Methods throw {@link StoreException} when the database fails.
 */
public interface Store {

    /** Adds a PC with the SHA-256 of its secret; it counts as seen now. */
    void addPc(String pcId, byte[] secretHash);

    /** True when {@code pcId} exists and its stored hash equals {@code secretHash}. */
    boolean checkPc(String pcId, byte[] secretHash);

    /** Marks the PC seen now, which keeps it from the 90-day cleanup. */
    void seen(String pcId);

    /** Marks all these PCs seen now, in one statement (the relay's hourly sweep of its connected PCs). */
    default void seenAll(java.util.Collection<String> pcIds) {
        for (String pcId : pcIds) seen(pcId);
    }

    /** Registers a phone's FCM token for the PC. One token may be registered for several PCs; a repeat is a no-op. */
    void addPushTarget(String pcId, String fcmToken);

    /**
     * Registers the token for the PC unless the PC already holds {@code max} other tokens, in one statement. True
     * when the token is held after it (added now, or already there); false when the cap refused it.
     */
    boolean addPushTarget(String pcId, String fcmToken, int max);

    /** The FCM tokens registered for the PC. */
    List<String> pushTargets(String pcId);

    /** Forgets one token for every PC (FCM said it is dead). */
    void removePushTarget(String fcmToken);

    /** Forgets one token for one PC only (the phone unpaired from that PC); its other PCs keep it. */
    void removePushTarget(String pcId, String fcmToken);

    /** Forgets every token of the PC. */
    void removePushTargets(String pcId);

    /** Deletes the PCs last seen before {@code cutoff}, and their tokens; returns how many PCs went. */
    int deleteUnseenSince(Instant cutoff);
}
