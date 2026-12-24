// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import com.botmaker.relay.Ids;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runs against a real Postgres 17 in Docker; skipped, not faked, when Docker is not there. */
@Testcontainers(disabledWithoutDocker = true)
class PostgresStoreTest extends AccountStoreContract {

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17");

    private final List<PostgresStore> opened = new ArrayList<>();
    private PostgresStore store;

    @Override
    Store store() {
        return store;
    }

    /** The rows carry the database's own clock, which a test cannot move: the sweep's "now" moves instead. */
    @Override
    Instant later(Duration d) {
        return Instant.now().plus(d);
    }

    @BeforeEach
    void freshStore() throws SQLException {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("drop schema if exists pilot cascade");
        }
        store = open();
    }

    @AfterEach
    void closeStores() {
        opened.forEach(PostgresStore::close);
    }

    private PostgresStore open() {
        return open(POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    /** A store that the end of the test closes. */
    private PostgresStore open(String user, String password) {
        PostgresStore made = new PostgresStore(POSTGRES.getJdbcUrl(), user, password);
        opened.add(made);
        return made;
    }

    @Test
    void callsShareAFewConnections() throws Exception {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        try (var threads = Executors.newFixedThreadPool(20)) {
            List<Future<Boolean>> answers = new ArrayList<>();
            for (int i = 0; i < 400; i++) answers.add(threads.submit(() -> store.checkPc(pc, Ids.hash("x"))));
            for (Future<Boolean> answer : answers) assertTrue(answer.get());
        }
        int open = poolConnections();
        assertTrue(open >= 1 && open <= PostgresStore.MAX_CONNECTIONS, open + " open: kept, and never past the cap");
    }

    @Test
    void theStoreAnswersAgainAfterTheDatabaseDroppedItsConnections() throws Exception {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("select pg_terminate_backend(pid) from pg_stat_activity where " + POOL_CONNECTIONS);
        }
        Thread.sleep(600);                               // the pool trusts a connection used in the last half second
        assertTrue(store.reachable());
        assertTrue(store.checkPc(pc, Ids.hash("x")));
    }

    @Test
    void closingTheStoreClosesItsConnections() throws Exception {
        assertTrue(poolConnections() >= 1);
        store.close();
        for (int i = 0; i < 50 && poolConnections() > 0; i++) Thread.sleep(100);
        assertEquals(0, poolConnections());
        assertFalse(store.reachable());
    }

    @Test
    void aRefusedLoginSaysWhyAndLeavesNothingOpen() throws Exception {
        int before = poolConnections();
        StoreException refused = assertThrows(StoreException.class, () -> open(POSTGRES.getUsername(), "wrong"));
        assertTrue(refused.getCause() instanceof SQLException, "the database's own reason, not the pool's");
        assertFalse(refused.getCause().getMessage().contains("wrong"), "never the password");
        assertEquals(before, poolConnections());
    }

    private static final String POOL_CONNECTIONS =
            "pid <> pg_backend_pid() and datname = current_database() and backend_type = 'client backend'";

    private static int poolConnections() throws SQLException {
        try (Connection c = connect(); Statement s = c.createStatement();
             var rows = s.executeQuery("select count(*) from pg_stat_activity where " + POOL_CONNECTIONS)) {
            rows.next();
            return rows.getInt(1);
        }
    }

    @Test
    void postgresRoundTrip() {
        String pc = Ids.pcId();
        byte[] hash = Ids.hash("the-secret");
        assertFalse(store.checkPc(pc, hash), "unknown PC");

        store.addPc(pc, hash);
        assertTrue(store.checkPc(pc, hash));
        assertFalse(store.checkPc(pc, Ids.hash("another-secret")), "wrong secret");
        assertFalse(store.checkPc(Ids.pcId(), hash), "right secret, other PC");

        assertEquals(List.of(), store.pushTargets(pc));
        store.addPushTarget(pc, "token-1");
        store.addPushTarget(pc, "token-2");
        store.addPushTarget(pc, "token-2");              // the same token again is not a second target
        assertEquals(List.of("token-1", "token-2"), sorted(store.pushTargets(pc)));

        store.removePushTarget("token-1");
        assertEquals(List.of("token-2"), store.pushTargets(pc));

        store.addPushTarget(pc, "token-3");
        store.removePushTargets(pc);
        assertEquals(List.of(), store.pushTargets(pc));
        assertTrue(store.checkPc(pc, hash), "removing targets keeps the PC");
    }

    @Test
    void tokenSharedByTwoPcs() {
        String a = Ids.pcId();
        String b = Ids.pcId();
        store.addPc(a, Ids.hash("a"));
        store.addPc(b, Ids.hash("b"));
        store.addPushTarget(a, "shared");
        store.addPushTarget(b, "shared");
        store.addPushTarget(b, "shared");                // the same pair again changes nothing
        assertEquals(List.of("shared"), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b));

        store.removePushTargets(a);
        assertEquals(List.of(), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b), "forgetting one PC's tokens leaves the other's");

        store.addPushTarget(a, "shared");
        store.removePushTarget("shared");                // FCM says it is gone: gone for every PC
        assertEquals(List.of(), store.pushTargets(a));
        assertEquals(List.of(), store.pushTargets(b));
    }

    @Test
    void unregisterRemovesTheTokenOfOnePcOnly() {
        String a = Ids.pcId();
        String b = Ids.pcId();
        store.addPc(a, Ids.hash("a"));
        store.addPc(b, Ids.hash("b"));
        store.addPushTarget(a, "shared");
        store.addPushTarget(a, "other");
        store.addPushTarget(b, "shared");
        store.removePushTarget(a, "shared");             // the phone unpaired from a
        assertEquals(List.of("other"), store.pushTargets(a));
        assertEquals(List.of("shared"), store.pushTargets(b), "b keeps the phone's registration");
        store.removePushTarget(a, "never-there");        // nothing to remove: no error
    }

    @Test
    void theCappedRegisterRefusesPastTheCapInTheStatement() {
        String a = Ids.pcId();
        String b = Ids.pcId();
        store.addPc(a, Ids.hash("a"));
        store.addPc(b, Ids.hash("b"));
        assertTrue(store.addPushTarget(a, "t1", 2));
        assertTrue(store.addPushTarget(a, "t1", 2), "already held: true, not a second row");
        assertTrue(store.addPushTarget(a, "t2", 2));
        assertFalse(store.addPushTarget(a, "t3", 2), "past the cap: refused");
        assertTrue(store.addPushTarget(a, "t2", 2), "a held token is still true at the cap");
        assertTrue(store.addPushTarget(b, "t3", 2), "another PC's cap is its own");
        assertEquals(List.of("t1", "t2"), store.pushTargets(a).stream().sorted().toList());
    }

    @Test
    void aRoleWithoutCreateOnTheDatabaseStartsOnAnExistingSchema() throws SQLException {
        // The deployed relay's role: the schema is made for it (owned by it), and it has no CREATE on the database
        // (m2 of the final review). It makes its tables itself, at its first start and every start after.
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("drop schema if exists pilot cascade");
            s.execute("drop role if exists relay_only");
            s.execute("create role relay_only login password 'relay-only-test'");
            s.execute("revoke create on database " + c.getCatalog() + " from public");
            s.execute("create schema pilot authorization relay_only");
        }
        PostgresStore limited = open("relay_only", "relay-only-test");
        String pc = Ids.pcId();
        limited.addPc(pc, Ids.hash("x"));
        PostgresStore again = open("relay_only", "relay-only-test");
        assertTrue(again.checkPc(pc, Ids.hash("x")));
        assertTrue(again.claimPc(pc, "u1", "Desk"), "schema v2 (alter table on pcs) ran under the limited role");
        assertEquals(1, again.pcsOf("u1", null).size());
    }

    @Test
    void theAccountSchemaIsAppliedTwiceAndKeepsItsRows() {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        assertTrue(store.claimPc(pc, "u1", "Desk"));
        String device = store.addDevice("u1", new byte[]{1}, "Phone").orElseThrow();
        store.approve(pc, device);
        PostgresStore second = open();
        assertTrue(second.isApproved(pc, device));
        assertEquals(1, second.pcsOf("u1", device).size());
    }

    @Test
    void schemaV3DropsJoinRequestsWithoutACommitAndKeepsTheRest() throws SQLException {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        assertTrue(store.claimPc(pc, "u1", "Desk"));
        String device = store.addDevice("u1", new byte[]{1}, "Phone").orElseThrow();
        String old = Ids.joinId();
        try (Connection c = connect(); Statement s = c.createStatement()) {
            // The table as schema v2 left it, with one request asked before commit then reveal.
            s.execute("alter table pilot.join_requests drop column commitment, drop column opener, "
                    + "drop column revealed");
            s.execute("insert into pilot.join_requests (id, pc_id, device_id) values ('" + old + "', '" + pc
                    + "', '" + device + "')");
        }
        PostgresStore upgraded = open();
        assertTrue(upgraded.joinOf("u1", old).isEmpty(), "no commit: it cannot be answered, so it went");
        byte[] commit = new byte[32];
        commit[5] = 7;
        String id = upgraded.addJoin("u1", pc, device, commit).orElseThrow().requestId();
        PostgresStore again = open();
        assertArrayEquals(commit, again.joinOf("u1", id).orElseThrow().commit(), "applied again: the row stays");
    }

    @Test
    void deletingAPcDeletesItsApprovalsAndJoins() throws SQLException {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        store.claimPc(pc, "u1", "Desk");
        String device = store.addDevice("u1", new byte[]{1}, "Phone").orElseThrow();
        store.approve(pc, device);
        store.putSealed(pc, device, new byte[]{7});
        store.addJoin("u1", pc, device, new byte[32]);
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("delete from pilot.pcs where pc_id = '" + pc + "'");
            for (String table : List.of("device_approvals", "sealed_pairings", "join_requests")) {
                var rows = s.executeQuery("select count(*) from pilot." + table);
                rows.next();
                assertEquals(0, rows.getInt(1), table + " went with the PC");
            }
            var devices = s.executeQuery("select count(*) from pilot.devices");
            devices.next();
            assertEquals(1, devices.getInt(1), "the device belongs to the account, not the PC");
        }
    }

    @Test
    void deletingAPcDeletesItsPushTargets() throws SQLException {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        store.addPushTarget(pc, "token-1");
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("delete from pilot.pcs where pc_id = '" + pc + "'");
            var rows = s.executeQuery("select count(*) from pilot.push_targets");
            rows.next();
            assertEquals(0, rows.getInt(1), "cascade");
        }
    }

    @Test
    void theSchemaIsAppliedOnceAndKeepsItsRows() {
        String pc = Ids.pcId();
        store.addPc(pc, Ids.hash("x"));
        PostgresStore second = open();
        assertTrue(second.checkPc(pc, Ids.hash("x")));
    }

    @Test
    void deleteUnseen90Days() throws SQLException {
        String old = Ids.pcId();
        String oldButSeen = Ids.pcId();
        String fresh = Ids.pcId();
        for (String pc : List.of(old, oldButSeen, fresh)) store.addPc(pc, Ids.hash(pc));
        store.addPushTarget(old, "old-token");
        age(old, 91);
        age(oldButSeen, 91);
        store.seen(oldButSeen);                          // seen again: no longer 91 days old

        int deleted = store.deleteUnseenSince(Instant.now().minus(Duration.ofDays(90)));

        assertEquals(1, deleted);
        assertFalse(store.checkPc(old, Ids.hash(old)));
        assertEquals(List.of(), store.pushTargets(old), "its targets went with it");
        assertTrue(store.checkPc(oldButSeen, Ids.hash(oldButSeen)));
        assertTrue(store.checkPc(fresh, Ids.hash(fresh)));
        assertEquals(0, store.deleteUnseenSince(Instant.now().minus(Duration.ofDays(90))), "nothing more to delete");
    }

    @Test
    void theSeenSweepMarksEveryPcInOneStatement() throws SQLException {
        String a = Ids.pcId();
        String b = Ids.pcId();
        String left = Ids.pcId();
        for (String pc : List.of(a, b, left)) {
            store.addPc(pc, Ids.hash(pc));
            age(pc, 91);
        }
        store.seenAll(List.of(a, b));
        store.seenAll(List.of());                        // nothing connected: no statement, no error
        assertEquals(1, store.deleteUnseenSince(Instant.now().minus(Duration.ofDays(90))), "only the unswept one");
        assertTrue(store.checkPc(a, Ids.hash(a)) && store.checkPc(b, Ids.hash(b)));
        assertFalse(store.checkPc(left, Ids.hash(left)));
    }

    private void age(String pc, int days) throws SQLException {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("update pilot.pcs set last_seen = now() - interval '" + days + " days' where pc_id = '" + pc
                    + "'");
        }
    }

    private static Connection connect() throws SQLException {
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    private static List<String> sorted(List<String> list) {
        return list.stream().sorted().toList();
    }
}
