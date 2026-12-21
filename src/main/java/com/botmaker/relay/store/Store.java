// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What the relay keeps: the PCs that registered (a hash of each one's secret, never the secret) and the phones'
 * push tokens, and, for signed-in phones, accounts (a uid, devices' public keys, PC names, approvals, join requests,
 * sealed pairings). No email, no person's name, no token, no private key. Methods throw {@link StoreException} when the database fails.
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

    // ---- Accounts. Every method below is scoped in SQL by the caller's verified uid or by the PC it speaks for; none
    // reads or changes another account's rows. They hold no email, no person's name, no token.

    /** A PC as its owner's phone lists it: {@code approved} says whether the asking device holds its pairing. */
    record PcRow(String pcId, String name, boolean approved) {
    }

    /** A signed-in phone: its public key (never a private one) and its name. */
    record DeviceRow(String deviceId, String name, byte[] publicKey, Instant lastSeen) {
    }

    /**
     * A phone asking to join a PC: the PC's owner shows {@code deviceName} and a check code from {@code publicKey}, the
     * phone's salt (committed to by {@code commit}) and the opener's nonce. {@code opener} is null until an approver
     * opened it: {@link #PC_OPENER} for the PC, else the approving device's id. {@code revealed}: the joiner sent its
     * salt (the relay forwarded it and kept nothing of it).
     */
    record JoinRow(String requestId, String pcId, String deviceId, String deviceName, byte[] publicKey,
                   byte[] commit, String opener, boolean revealed, Instant created) {
    }

    /** The {@link JoinRow#opener} of a request the PC itself opened. Never a device id (those are 26 characters). */
    String PC_OPENER = "pc";

    /** Creates the account row, or marks it seen now. */
    void touchAccount(String uid);

    /**
     * Makes {@code uid} the owner of the PC and sets its name, creating the account row. False when another account
     * owns it or the PC is unknown; true when {@code uid} already owns it (a rename).
     */
    boolean claimPc(String pcId, String uid, String name);

    /**
     * {@code uid} gives the PC up, if it owns it: the PC has no owner afterwards and no approvals, join requests or
     * sealed pairings, and is marked {@code rekey_due} (the account's phones still hold its pairing, and the PC may
     * change hands). Anyone else's call changes nothing.
     */
    void releasePc(String pcId, String uid);

    /** The PCs {@code uid} owns; {@code approved} is true for those {@code deviceId} (one of {@code uid}'s) holds. */
    List<PcRow> pcsOf(String uid, String deviceId);

    /** Devices one account may hold, at most. */
    int MAX_DEVICES_PER_ACCOUNT = 10;

    /**
     * Adds a device to the account (creating the account row) and returns its new id. Empty, and nothing stored, when
     * the account already holds {@link #MAX_DEVICES_PER_ACCOUNT} devices (counted under the account row's lock).
     */
    Optional<String> addDevice(String uid, byte[] publicKey, String name);

    /** The devices of {@code uid}. */
    List<DeviceRow> devicesOf(String uid);

    /**
     * Removes the device if it is {@code uid}'s, with its approvals, join requests and sealed pairings, and marks every
     * PC it was approved for {@code rekey_due}. Returns those PC ids; empty (and nothing changed) when it is not
     * {@code uid}'s.
     */
    List<String> removeDevice(String uid, String deviceId);

    /**
     * Records that the device holds the PC's pairing. Only a device of the PC's own owner is recorded; any other pair
     * is ignored. A repeat is a no-op.
     */
    void approve(String pcId, String deviceId);

    /** True when the device holds the PC's pairing. */
    boolean isApproved(String pcId, String deviceId);

    /**
     * {@code uid}'s device asks to join one of {@code uid}'s PCs, committed to {@code commit}. A repeat from the same
     * device for the same PC returns the pending request: with the new commit while nobody opened it (the phone may
     * have lost its salt), unchanged once opened. Empty (and nothing stored) when the PC or the device is not
     * {@code uid}'s, or when 3 requests are pending for the PC or 10 for the account.
     */
    Optional<JoinRow> addJoin(String uid, String pcId, String deviceId, byte[] commit);

    /**
     * {@code opener} ({@link #PC_OPENER} or a device id) opens a live, unopened join request of the PC {@code pcId}.
     * True when it did; false, and nothing changed, when it is unknown, expired, of another PC, or opened already.
     */
    boolean openJoin(String pcId, String requestId, String opener);

    /**
     * The joiner {@code deviceId} revealed its salt for its live request of the PC {@code pcId}: marks it revealed.
     * Returns the opener; empty, and nothing changed, when the request is not that device's, not opened yet, or
     * revealed already.
     */
    Optional<String> revealJoin(String pcId, String requestId, String deviceId);

    /**
     * Its {@code opener} answers a live join request of the PC {@code pcId}, and deletes it (approved or refused).
     * {@code approved} needs the request revealed, and also records the approval, like {@link #approve}; the caller
     * then {@link #putSealed puts} the sealed pairing. Returns the asking device's id; empty, and nothing changed,
     * when the request does not exist, expired, belongs to another PC, was opened by another (or nobody), or is
     * approved before its reveal.
     */
    Optional<String> answerJoin(String pcId, String requestId, String opener, boolean approved);

    /**
     * The opener {@code opener} left: deletes the PC's join request it opened. Returns the asking device's id; empty
     * when there was no such request (answered, expired, or not that opener's).
     */
    Optional<String> dropOpenedJoin(String pcId, String requestId, String opener);

    /**
     * A live join request of {@code uid}'s (its device and its PC are both {@code uid}'s); empty for another account's
     * request, an unknown or an expired one. Lets an answer find its request after a relay restart.
     */
    Optional<JoinRow> joinOf(String uid, String requestId);

    /** The uid that owns the PC; empty when nobody does or the PC is unknown. */
    Optional<String> ownerOf(String pcId);

    /** The devices approved for the PC that belong to its owner (only those may get its sealed pairings). */
    List<DeviceRow> approvedDevices(String pcId);

    /**
     * Keeps the sealed pairing for a device (a newer one replaces the older). Only for a device already
     * {@link #approve approved} for the PC; any other pair is ignored.
     */
    void putSealed(String pcId, String deviceId, byte[] blob);

    /** Bytes of a {@link #stamp}. */
    int STAMP_BYTES = 16;

    /**
     * Names one exact sealed blob: the first {@value #STAMP_BYTES} bytes of its SHA-256. The relay sends it with the
     * blob and the phone echoes it in its ack, so an ack of an older blob never deletes a newer one.
     */
    static byte[] stamp(byte[] blob) {
        try {
            return java.util.Arrays.copyOf(java.security.MessageDigest.getInstance("SHA-256").digest(blob),
                    STAMP_BYTES);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e);
        }
    }

    /**
     * The sealed pairings (pcId to blob, ordered by pcId) waiting for {@code uid}'s device; reading deletes nothing (the
     * device {@link #ackSealed acks} each). Another account's device id reads nothing.
     */
    List<Map.Entry<String, byte[]>> sealedFor(String uid, String deviceId);

    /**
     * The device has the PC's sealed pairing whose {@link #stamp} is {@code stamp}: deletes it. True when a row went;
     * scoped by uid, device and PC, so another account's call deletes nothing, and a stamp of another blob (an older
     * one the newer replaced) deletes nothing.
     */
    boolean ackSealed(String uid, String deviceId, String pcId, byte[] stamp);

    /** True when the PC must re-key before the relay routes any phone to it. */
    default boolean rekeyDue(String pcId) {
        return rekeyGeneration(pcId).isPresent();
    }

    /**
     * While the PC must re-key: a number that changes each time it is marked again (a removal, a release). Empty when
     * no re-key is due or the PC is unknown.
     */
    java.util.OptionalLong rekeyGeneration(String pcId);

    /**
     * The PC has re-keyed for the mark {@code generation} it read before: clears the mark, only if it was not marked
     * again meanwhile. True when cleared.
     */
    boolean clearRekeyDue(String pcId, long generation);

    /**
     * Deletes the account with its devices, approvals, join requests and sealed pairings; releases its PCs and marks
     * them {@code rekey_due}. Returns those PC ids; empty when there is no such account.
     */
    List<String> deleteAccount(String uid);

    /**
     * Drops join requests older than 10 minutes, sealed pairings older than 30 days and accounts unseen for 2 years
     * (their PCs are released and marked {@code rekey_due}). Returns how many rows went, accounts counted without
     * their devices.
     */
    int expire(Instant now);

    /** Whether the database answers now, within a few seconds; for {@code /health}. Never throws. */
    default boolean reachable() {
        return true;
    }
}
