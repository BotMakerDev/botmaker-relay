// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import com.botmaker.relay.Ids;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The account methods of {@link Store}, run against {@link MemoryStore} and {@link PostgresStore} alike. */
abstract class AccountStoreContract {

    /** A fresh, empty store. */
    abstract Store store();

    /**
     * The "now" to hand to {@code expire}, {@code d} after the test began. The memory store moves its clock there; the
     * Postgres store stamps rows with the database's clock, so it just adds {@code d} to the real time.
     */
    abstract Instant later(Duration d);

    private static final byte[] KEY = {1, 2, 3};

    private static List<String> sortedOf(String... ids) {
        return java.util.Arrays.stream(ids).sorted().toList();
    }

    /** A new device of {@code uid}; the test expects it under the cap. */
    private static String device(Store s, String uid, byte[] key, String name) {
        return s.addDevice(uid, key, name).orElseThrow();
    }

    private String pc(Store s) {
        String pc = Ids.pcId();
        s.addPc(pc, Ids.hash(pc));
        return pc;
    }

    private String ownedPc(Store s, String uid, String name) {
        String pc = pc(s);
        assertTrue(s.claimPc(pc, uid, name));
        return pc;
    }

    @Test
    void claimRefusedWhenOwnedByAnother() {
        Store s = store();
        String pc = pc(s);
        assertTrue(s.claimPc(pc, "u1", "Desk"));
        assertFalse(s.claimPc(pc, "u2", "Mine now"), "one owner per PC");
        assertEquals(List.of(), s.pcsOf("u2", null));
        assertTrue(s.claimPc(pc, "u1", "Desk 2"), "the owner claims again: a rename, no error");
        assertEquals(List.of(new Store.PcRow(pc, "Desk 2", false)), s.pcsOf("u1", null));
        assertFalse(s.claimPc(Ids.pcId(), "u1", "Ghost"), "an unknown PC is not claimed");
        s.releasePc(pc, "u2");                           // not the owner: changes nothing
        assertEquals(1, s.pcsOf("u1", null).size());
        s.releasePc(pc, "u1");
        assertEquals(List.of(), s.pcsOf("u1", null));
        assertTrue(s.claimPc(pc, "u2", "Free now"), "released: another account may claim it");
    }

    @Test
    void pcsOfListsOnlyTheUidsPcs() {
        Store s = store();
        String a = ownedPc(s, "u1", "A");
        String b = ownedPc(s, "u1", "B");
        String c = ownedPc(s, "u2", "C");
        pc(s);                                           // registered, never claimed
        String d1 = device(s, "u1", KEY, "Phone");
        s.approve(a, d1);

        assertEquals(List.of(new Store.PcRow(a, "A", true), new Store.PcRow(b, "B", false)),
                s.pcsOf("u1", d1).stream().sorted(Comparator.comparing(Store.PcRow::name)).toList());
        assertEquals(List.of(new Store.PcRow(c, "C", false)), s.pcsOf("u2", d1),
                "u1's device is never approved on u2's list");
        assertEquals(List.of(new Store.PcRow(c, "C", false)), s.pcsOf("u2", null));
        assertEquals(List.of(), s.pcsOf("nobody", d1));
    }

    @Test
    void approveIsIdempotentAndOnlyWithinOneAccount() {
        Store s = store();
        String a = ownedPc(s, "u1", "A");
        String mine = device(s, "u1", KEY, "Mine");
        String theirs = device(s, "u2", KEY, "Theirs");
        s.approve(a, mine);
        s.approve(a, mine);
        assertTrue(s.isApproved(a, mine));
        s.approve(a, theirs);                            // another account's device: refused, no error
        assertFalse(s.isApproved(a, theirs));
        s.approve(Ids.pcId(), mine);                     // unknown PC: no error, no row
        assertFalse(s.isApproved(Ids.pcId(), mine));
        assertFalse(s.isApproved(a, "no-such-device"));
        s.releasePc(a, "u1");
        assertFalse(s.isApproved(a, mine), "a released PC keeps no approvals");
    }

    @Test
    void addDeviceListsPerAccount() {
        Store s = store();
        String d1 = device(s, "u1", new byte[]{9, 8}, "Pixel");
        String d2 = device(s, "u1", KEY, "Galaxy");
        device(s, "u2", KEY, "Other");
        assertNotEquals(d1, d2);
        List<Store.DeviceRow> rows = s.devicesOf("u1");
        assertEquals(2, rows.size());
        Store.DeviceRow pixel = rows.stream().filter(r -> r.deviceId().equals(d1)).findFirst().orElseThrow();
        assertEquals("Pixel", pixel.name());
        assertArrayEquals(new byte[]{9, 8}, pixel.publicKey());
        assertEquals(1, s.devicesOf("u2").size());
        assertEquals(List.of(), s.devicesOf("u3"));
        s.touchAccount("u1");
        s.touchAccount("u1");                            // a repeat is a no-op
        s.touchAccount("u9");                            // a new account row
        assertEquals(2, s.devicesOf("u1").size());
    }

    @Test
    void addJoinCapsThreePerPcTenPerAccount() {
        Store s = store();
        List<String> pcs = new ArrayList<>();
        for (int i = 0; i < 4; i++) pcs.add(ownedPc(s, "u1", "PC" + i));
        List<String> devices = new ArrayList<>();
        for (int i = 0; i < 4; i++) devices.add(device(s, "u1", KEY, "Phone" + i));

        Optional<Store.JoinRow> first = s.addJoin("u1", pcs.get(0), devices.get(0));
        assertTrue(first.isPresent());
        assertEquals(pcs.get(0), first.get().pcId());
        assertEquals(devices.get(0), first.get().deviceId());
        assertEquals("Phone0", first.get().deviceName());
        assertArrayEquals(KEY, first.get().publicKey());
        assertEquals(first.get().requestId(),
                s.addJoin("u1", pcs.get(0), devices.get(0)).orElseThrow().requestId(),
                "the same device asking again for the same PC is the same request, and not a second slot");
        assertTrue(s.addJoin("u1", pcs.get(0), devices.get(1)).isPresent());
        assertTrue(s.addJoin("u1", pcs.get(0), devices.get(2)).isPresent());
        assertTrue(s.addJoin("u1", pcs.get(0), devices.get(3)).isEmpty(), "a 4th pending request on one PC");

        for (int pc = 1; pc <= 2; pc++) {
            for (int d = 0; d < 3; d++) assertTrue(s.addJoin("u1", pcs.get(pc), devices.get(d)).isPresent());
        }
        assertTrue(s.addJoin("u1", pcs.get(3), devices.get(0)).isPresent());      // the 10th of the account
        assertTrue(s.addJoin("u1", pcs.get(3), devices.get(1)).isEmpty(), "an 11th pending request on one account");

        assertTrue(s.answerJoin(pcs.get(0), first.get().requestId(), false).isPresent());  // refused: slot free
        assertTrue(s.addJoin("u1", pcs.get(3), devices.get(1)).isPresent());
    }

    @Test
    void addJoinRefusesAnotherUidsPc() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String free = pc(s);
        String theirs = device(s, "u2", KEY, "Theirs");
        String mine = device(s, "u1", KEY, "Mine");
        assertTrue(s.addJoin("u2", pc, theirs).isEmpty(), "u2 asks to join u1's PC");
        assertTrue(s.addJoin("u1", pc, theirs).isEmpty(), "u1 names u2's device");
        assertTrue(s.addJoin("u1", free, mine).isEmpty(), "a PC nobody owns");
        assertTrue(s.addJoin("u1", Ids.pcId(), mine).isEmpty(), "an unknown PC");
        assertTrue(s.addJoin("u1", pc, "no-such-device").isEmpty());
        assertEquals(0, s.expire(later(Duration.ofMinutes(11))), "the refused asks left no row");
        assertTrue(s.addJoin("u1", pc, mine).isPresent());
    }

    @Test
    void answerJoinIsScopedToThePcAndDeletesTheRequest() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String otherPc = ownedPc(s, "u2", "B");
        String d = device(s, "u1", KEY, "Phone");
        Store.JoinRow join = s.addJoin("u1", pc, d).orElseThrow();

        assertTrue(s.answerJoin(otherPc, join.requestId(), true).isEmpty(), "another PC answers: refused");
        assertTrue(s.answerJoin(otherPc, join.requestId(), false).isEmpty());
        assertFalse(s.isApproved(pc, d));
        assertEquals(join.requestId(), s.addJoin("u1", pc, d).orElseThrow().requestId(), "still pending");
        assertTrue(s.answerJoin(pc, "no-such-request", true).isEmpty(), "an unknown request");

        assertEquals(Optional.of(d), s.answerJoin(pc, join.requestId(), true), "the right PC approves: the asker");
        assertTrue(s.isApproved(pc, d), "approving records the approval");
        assertTrue(s.answerJoin(pc, join.requestId(), true).isEmpty(), "answered once: the row is gone");
        assertEquals(0, s.expire(later(Duration.ofMinutes(11))), "nothing left to expire");

        s.removeDevice("u1", d);
        String d2 = device(s, "u1", KEY, "Other");
        Store.JoinRow second = s.addJoin("u1", pc, d2).orElseThrow();
        assertEquals(Optional.of(d2), s.answerJoin(pc, second.requestId(), false), "a refusal answers too");
        assertFalse(s.isApproved(pc, d2), "a refusal approves nothing");
        assertNotEquals(second.requestId(), s.addJoin("u1", pc, d2).orElseThrow().requestId(), "the row was deleted");
    }

    @Test
    void releasePcMarksRekeyDue() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", KEY, "Phone");
        s.approve(pc, d);
        assertFalse(s.rekeyDue(pc));
        s.releasePc(pc, "u2");
        assertFalse(s.rekeyDue(pc), "not the owner: nothing changes");
        s.releasePc(pc, "u1");
        assertTrue(s.rekeyDue(pc), "the account's phones still hold the pairing: the PC must re-key");
        assertFalse(s.isApproved(pc, d));
    }

    @Test
    void sealedRefusesAnotherUid() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", KEY, "One");
        device(s, "u2", KEY, "Theirs");
        s.approve(pc, d);
        s.putSealed(pc, d, new byte[]{1});
        assertEquals(List.of(), s.sealedFor("u2", d), "another account names the device id: nothing read");
        assertEquals(List.of(), s.sealedFor("nobody", d));
        byte[] stamp = Store.stamp(new byte[]{1});
        assertFalse(s.ackSealed("u2", d, pc, stamp), "another account cannot delete it");
        assertFalse(s.ackSealed("nobody", d, pc, stamp));
        assertEquals(1, s.sealedFor("u1", d).size(), "the blob was left in place for its owner");
    }

    @Test
    void addDeviceCapsTenPerAccount() {
        Store s = store();
        for (int i = 0; i < 10; i++) assertTrue(s.addDevice("u1", KEY, "Phone" + i).isPresent());
        assertTrue(s.addDevice("u1", KEY, "Eleventh").isEmpty(), "an 11th device of one account");
        assertEquals(10, s.devicesOf("u1").size(), "nothing stored for the refused one");
        assertTrue(s.addDevice("u2", KEY, "Other account").isPresent(), "the cap is per account");
        s.removeDevice("u1", s.devicesOf("u1").getFirst().deviceId());
        assertTrue(s.addDevice("u1", KEY, "Room again").isPresent(), "a removed device frees its place");
    }

    @Test
    void removeDeviceMarksItsPcsRekeyDue() {
        Store s = store();
        String a = ownedPc(s, "u1", "A");
        String b = ownedPc(s, "u1", "B");
        String c = ownedPc(s, "u1", "C");
        String d1 = device(s, "u1", KEY, "One");
        String d2 = device(s, "u1", KEY, "Two");
        s.approve(a, d1);
        s.approve(b, d1);
        s.approve(a, d2);
        s.addJoin("u1", c, d1);
        assertFalse(s.rekeyDue(a));

        assertEquals(List.of(), s.removeDevice("u2", d1), "another account removes nothing");
        assertEquals(List.of(), s.removeDevice("u1", "no-such-device"));
        assertEquals(2, s.devicesOf("u1").size());
        assertFalse(s.rekeyDue(a));

        assertEquals(sortedOf(a, b), s.removeDevice("u1", d1).stream().sorted().toList());
        assertTrue(s.rekeyDue(a));
        assertTrue(s.rekeyDue(b));
        assertFalse(s.rekeyDue(c), "a PC the device was never approved for");
        assertEquals(List.of(d2), s.devicesOf("u1").stream().map(Store.DeviceRow::deviceId).toList());
        assertFalse(s.isApproved(a, d1));
        assertTrue(s.isApproved(a, d2), "the other device keeps its approval");
        assertEquals(0, s.expire(later(Duration.ofMinutes(11))), "its join request went with it");
        assertEquals(List.of(), s.removeDevice("u1", d1), "a second removal is a no-op");

        assertTrue(s.clearRekeyDue(a, s.rekeyGeneration(a).orElseThrow()));
        assertFalse(s.rekeyDue(a));
        assertTrue(s.rekeyDue(b));
        assertFalse(s.rekeyDue(Ids.pcId()), "an unknown PC is not due");
    }

    @Test
    void sealedStaysUntilAcked() {
        Store s = store();
        String a = ownedPc(s, "u1", "A");
        String b = ownedPc(s, "u1", "B");
        String d1 = device(s, "u1", KEY, "One");
        String d2 = device(s, "u1", KEY, "Two");
        s.approve(a, d1);
        s.approve(b, d1);
        s.approve(a, d2);
        s.putSealed(a, d1, new byte[]{1});
        s.putSealed(a, d1, new byte[]{2});               // a newer blob replaces the older
        s.putSealed(b, d1, new byte[]{3});
        s.putSealed(a, d2, new byte[]{4});
        s.putSealed(b, d2, new byte[]{5});               // d2 is not approved for b: nothing stored

        List<Map.Entry<String, byte[]>> read = s.sealedFor("u1", d1);
        assertEquals(2, read.size());
        for (Map.Entry<String, byte[]> e : read) {
            assertArrayEquals(e.getKey().equals(a) ? new byte[]{2} : new byte[]{3}, e.getValue());
        }
        assertEquals(sortedOf(a, b), read.stream().map(Map.Entry::getKey).toList(), "ordered by PC id");
        assertEquals(2, s.sealedFor("u1", d1).size(), "reading deletes nothing");

        assertFalse(s.ackSealed("u1", d2, b, Store.stamp(new byte[]{5})), "d2 has nothing for b");
        assertFalse(s.ackSealed("u1", d1, a, Store.stamp(new byte[]{1})), "the replaced blob's stamp deletes nothing");
        assertEquals(2, s.sealedFor("u1", d1).size());
        assertTrue(s.ackSealed("u1", d1, a, Store.stamp(new byte[]{2})), "acked: deleted");
        assertFalse(s.ackSealed("u1", d1, a, Store.stamp(new byte[]{2})), "a second ack finds nothing");
        assertEquals(List.of(b), s.sealedFor("u1", d1).stream().map(Map.Entry::getKey).toList());
        assertEquals(1, s.sealedFor("u1", d2).size(), "another device's blobs were untouched");
        assertEquals(List.of(), s.sealedFor("u1", "no-such-device"));
    }

    @Test
    void joinOfIsScopedToTheUid() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", new byte[]{9, 8}, "Phone");
        Store.JoinRow join = s.addJoin("u1", pc, d).orElseThrow();

        Store.JoinRow found = s.joinOf("u1", join.requestId()).orElseThrow();
        assertEquals(pc, found.pcId());
        assertEquals(d, found.deviceId());
        assertEquals("Phone", found.deviceName());
        assertArrayEquals(new byte[]{9, 8}, found.publicKey());
        assertTrue(s.joinOf("u2", join.requestId()).isEmpty(), "another account sees nothing");
        assertTrue(s.joinOf("u1", "no-such-request").isEmpty());

        s.expire(later(Duration.ofMinutes(11)));
        assertTrue(s.joinOf("u1", join.requestId()).isEmpty(), "expired");
    }

    @Test
    void ownerAndApprovedDevicesOfAPc() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String free = pc(s);
        String d1 = device(s, "u1", new byte[]{1}, "One");
        String d2 = device(s, "u1", new byte[]{2}, "Two");
        device(s, "u1", new byte[]{3}, "Not approved");
        s.approve(pc, d1);
        s.approve(pc, d2);

        assertEquals(Optional.of("u1"), s.ownerOf(pc));
        assertEquals(Optional.empty(), s.ownerOf(free));
        assertEquals(Optional.empty(), s.ownerOf(Ids.pcId()));
        List<Store.DeviceRow> approved = s.approvedDevices(pc).stream()
                .sorted(Comparator.comparing(Store.DeviceRow::deviceId)).toList();
        assertEquals(sortedOf(d1, d2), approved.stream().map(Store.DeviceRow::deviceId).toList());
        for (Store.DeviceRow row : approved) {
            assertArrayEquals(row.deviceId().equals(d1) ? new byte[]{1} : new byte[]{2}, row.publicKey());
        }
        assertEquals(List.of(), s.approvedDevices(free));
        s.releasePc(pc, "u1");
        assertEquals(List.of(), s.approvedDevices(pc), "released: no approvals");
    }

    @Test
    void rekeyGenerationGuardsTheClear() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d1 = device(s, "u1", KEY, "One");
        String d2 = device(s, "u1", KEY, "Two");
        s.approve(pc, d1);
        s.approve(pc, d2);
        assertTrue(s.rekeyGeneration(pc).isEmpty());

        s.removeDevice("u1", d1);
        long first = s.rekeyGeneration(pc).orElseThrow();
        s.removeDevice("u1", d2);                        // removed again while the first re-key is under way
        long second = s.rekeyGeneration(pc).orElseThrow();
        assertNotEquals(first, second);
        assertFalse(s.clearRekeyDue(pc, first), "a re-key that began before the last removal clears nothing");
        assertTrue(s.rekeyDue(pc));
        assertTrue(s.clearRekeyDue(pc, second));
        assertFalse(s.rekeyDue(pc));
        assertFalse(s.clearRekeyDue(pc, second), "not due any more");
        assertFalse(s.clearRekeyDue(Ids.pcId(), 0));
    }

    @Test
    void deleteAccountReleasesPcsAndMarksRekeyDue() {
        Store s = store();
        String a = ownedPc(s, "u1", "A");
        String b = ownedPc(s, "u1", "B");
        String other = ownedPc(s, "u2", "Other");
        String d = device(s, "u1", KEY, "One");
        String otherDevice = device(s, "u2", KEY, "Theirs");
        s.approve(a, d);
        s.putSealed(a, d, new byte[]{1});
        s.addJoin("u1", b, d);
        s.approve(other, otherDevice);

        assertEquals(sortedOf(a, b), s.deleteAccount("u1").stream().sorted().toList());
        assertEquals(List.of(), s.pcsOf("u1", d));
        assertEquals(List.of(), s.devicesOf("u1"));
        assertEquals(List.of(), s.sealedFor("u1", d));
        assertTrue(s.rekeyDue(a));
        assertTrue(s.rekeyDue(b));
        assertFalse(s.isApproved(a, d));
        assertTrue(s.claimPc(a, "u3", "Taken over"), "released PCs are free to claim");
        assertEquals(List.of(), s.deleteAccount("u1"), "a second deletion is a no-op");
        assertEquals(List.of(), s.deleteAccount("never-existed"));

        assertEquals(List.of(new Store.PcRow(other, "Other", true)), s.pcsOf("u2", otherDevice),
                "the other account is untouched");
        assertFalse(s.rekeyDue(other));
        assertEquals(1, s.devicesOf("u2").size());
        assertEquals(0, s.expire(later(Duration.ofMinutes(11))), "its join request went with the account");
    }

    @Test
    void expireDropsJoinsAfterTenMinutes() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", KEY, "One");
        Store.JoinRow join = s.addJoin("u1", pc, d).orElseThrow();
        assertEquals(0, s.expire(later(Duration.ofMinutes(9))));
        assertEquals(join.requestId(), s.addJoin("u1", pc, d).orElseThrow().requestId(), "still pending at 9 minutes");
        assertEquals(1, s.expire(later(Duration.ofMinutes(11))));
        assertEquals(0, s.expire(later(Duration.ofMinutes(11))), "nothing more to drop");
        assertNotEquals(join.requestId(), s.addJoin("u1", pc, d).orElseThrow().requestId(), "a new request");
    }

    @Test
    void expireDropsSealedAfterThirtyDays() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", KEY, "One");
        s.approve(pc, d);
        s.putSealed(pc, d, new byte[]{1});
        assertEquals(0, s.expire(later(Duration.ofDays(29))));
        assertEquals(1, s.expire(later(Duration.ofDays(31))));
        assertEquals(List.of(), s.sealedFor("u1", d));
        assertTrue(s.isApproved(pc, d), "the approval stays; only the blob goes");
    }

    @Test
    void expireDropsAccountsUnseenForTwoYears() {
        Store s = store();
        String pc = ownedPc(s, "u1", "A");
        String d = device(s, "u1", KEY, "One");
        s.approve(pc, d);
        assertEquals(0, s.expire(later(Duration.ofDays(2 * 365 - 1))));
        assertEquals(1, s.devicesOf("u1").size());

        assertEquals(1, s.expire(later(Duration.ofDays(2 * 365 + 2))), "the account row");
        assertEquals(List.of(), s.devicesOf("u1"));
        assertEquals(List.of(), s.pcsOf("u1", d));
        assertTrue(s.rekeyDue(pc), "its PC was released and must re-key");
        assertTrue(s.claimPc(pc, "u2", "New owner"));
    }
}
