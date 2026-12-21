// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

import com.botmaker.relay.Ids;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * The {@link Store} in Postgres, schema {@code pilot}. It opens a connection for each call: the relay's few
 * database calls (a registration, a token, a daily cleanup) do not need a pool. At most {@link #MAX_CONNECTIONS}
 * are open at once, though: a flood of calls waits for a slot, then fails, and never exhausts the database's own
 * connections.
 */
public final class PostgresStore implements Store {

    /** A database that does not answer must not hold a request thread: seconds, as the pgjdbc properties take them. */
    static final int CONNECT_TIMEOUT_SECONDS = 5;
    /** How long {@link #reachable()} waits for the database's answer once connected. */
    private static final int PING_TIMEOUT_SECONDS = 2;
    static final int SOCKET_TIMEOUT_SECONDS = 15;
    /** Connections open at once, at most; a call past them waits up to {@link #CONNECT_TIMEOUT_SECONDS}. */
    static final int MAX_CONNECTIONS = 4;

    private final String url;
    private final String user;
    private final String password;
    private final Semaphore slots = new Semaphore(MAX_CONNECTIONS, true);

    /**
     * Connects once to check the database answers, and creates the tables when they are absent. The schema is created
     * only when it is missing: {@code create schema if not exists} needs CREATE on the database even when the schema
     * is there, and the relay's role holds CREATE on schema {@code pilot} only.
     */
    public PostgresStore(String url, String user, String password) {
        this.url = url;
        this.user = user;
        this.password = password;
        try (Connection c = connect(); Statement s = c.createStatement()) {
            boolean exists;
            try (ResultSet row = s.executeQuery("select to_regnamespace('pilot') is not null")) {
                exists = row.next() && row.getBoolean(1);
            }
            if (!exists) s.execute("create schema if not exists pilot");
            s.execute(schemaSql("/schema-v1.sql"));
            s.execute(schemaSql("/schema-v2.sql"));
            s.execute(schemaSql("/schema-v3.sql"));
        } catch (SQLException e) {
            throw new StoreException("Cannot apply the database schema", e);
        }
    }

    @Override
    public void addPc(String pcId, byte[] secretHash) {
        update("insert into pilot.pcs (pc_id, secret_hash) values (?, ?)", pcId, secretHash);
    }

    @Override
    public boolean checkPc(String pcId, byte[] secretHash) {
        try (Slot slot = slot(); Connection c = connect();
             PreparedStatement q = c.prepareStatement("select secret_hash from pilot.pcs where pc_id = ?")) {
            q.setString(1, pcId);
            try (ResultSet rows = q.executeQuery()) {
                return rows.next() && MessageDigest.isEqual(rows.getBytes(1), secretHash);
            }
        } catch (SQLException e) {
            throw new StoreException("Cannot check a PC", e);
        }
    }

    @Override
    public void seen(String pcId) {
        update("update pilot.pcs set last_seen = now() where pc_id = ?", pcId);
    }

    @Override
    public void seenAll(java.util.Collection<String> pcIds) {
        if (pcIds.isEmpty()) return;
        try (Slot slot = slot(); Connection c = connect();
             PreparedStatement q = c.prepareStatement("update pilot.pcs set last_seen = now() where pc_id = any (?)")) {
            q.setArray(1, c.createArrayOf("text", pcIds.toArray()));
            q.executeUpdate();
        } catch (SQLException e) {
            throw new StoreException("Cannot write to the database", e);
        }
    }

    @Override
    public void addPushTarget(String pcId, String fcmToken) {
        update("insert into pilot.push_targets (pc_id, fcm_token) values (?, ?) on conflict do nothing",
                pcId, fcmToken);
    }

    /**
     * One statement: the insert happens only while the PC holds fewer than {@code max} tokens, and the select says
     * whether the token is held after it. Calls for one PC run on one relay thread, so two never race on its cap.
     */
    @Override
    public boolean addPushTarget(String pcId, String fcmToken, int max) {
        String sql = """
                with added as (
                    insert into pilot.push_targets (pc_id, fcm_token)
                    select ?, ? where (select count(*) from pilot.push_targets where pc_id = ?) < ?
                    on conflict do nothing
                    returning 1)
                select exists (select 1 from added)
                    or exists (select 1 from pilot.push_targets where pc_id = ? and fcm_token = ?)""";
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            q.setString(1, pcId);
            q.setString(2, fcmToken);
            q.setString(3, pcId);
            q.setInt(4, max);
            q.setString(5, pcId);
            q.setString(6, fcmToken);
            try (ResultSet rows = q.executeQuery()) {
                return rows.next() && rows.getBoolean(1);
            }
        } catch (SQLException e) {
            throw new StoreException("Cannot write to the database", e);
        }
    }

    @Override
    public List<String> pushTargets(String pcId) {
        try (Slot slot = slot(); Connection c = connect();
             PreparedStatement q = c.prepareStatement("select fcm_token from pilot.push_targets where pc_id = ?")) {
            q.setString(1, pcId);
            List<String> tokens = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) tokens.add(rows.getString(1));
            }
            return tokens;
        } catch (SQLException e) {
            throw new StoreException("Cannot read push targets", e);
        }
    }

    @Override
    public void removePushTarget(String fcmToken) {
        update("delete from pilot.push_targets where fcm_token = ?", fcmToken);
    }

    @Override
    public void removePushTarget(String pcId, String fcmToken) {
        update("delete from pilot.push_targets where pc_id = ? and fcm_token = ?", pcId, fcmToken);
    }

    @Override
    public void removePushTargets(String pcId) {
        update("delete from pilot.push_targets where pc_id = ?", pcId);
    }

    @Override
    public int deleteUnseenSince(Instant cutoff) {
        return update("delete from pilot.pcs where last_seen < ?", Timestamp.from(cutoff));
    }

    private int update(String sql, Object... params) {
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) q.setObject(i + 1, params[i]);
            return q.executeUpdate();
        } catch (SQLException e) {
            throw new StoreException("Cannot write to the database", e);
        }
    }

    /** One of the {@link #MAX_CONNECTIONS} slots, held until closed. */
    private interface Slot extends AutoCloseable {
        @Override
        void close();
    }

    private Slot slot() {
        try {
            if (!slots.tryAcquire(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                throw new StoreException("Every database connection is busy", null);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new StoreException("Interrupted while waiting for a database connection", e);
        }
        return slots::release;
    }

    @Override
    public boolean reachable() {
        try (Slot slot = slot(); Connection c = connect()) {
            return c.isValid(PING_TIMEOUT_SECONDS);
        } catch (SQLException | StoreException e) {
            return false;
        }
    }

    private Connection connect() throws SQLException {
        Properties props = new Properties();
        props.setProperty("user", user);
        props.setProperty("password", password);
        props.setProperty("connectTimeout", String.valueOf(CONNECT_TIMEOUT_SECONDS));
        props.setProperty("socketTimeout", String.valueOf(SOCKET_TIMEOUT_SECONDS));
        return DriverManager.getConnection(url, props);
    }

    private static String schemaSql(String resource) {
        try (InputStream in = PostgresStore.class.getResourceAsStream(resource)) {
            if (in == null) throw new StoreException(resource + " is missing from the jar", null);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new StoreException("Cannot read " + resource, e);
        }
    }

    // ---- Accounts. Each method is one statement or one transaction, and every WHERE names the uid (or the device id
    // only the signed-in phone holds): nothing here reads or changes another account's rows.

    /** The age after which a join request is dead; the rows go at {@link #expire}, but they stop counting at once. */
    private static final String JOIN_LIVE = "created > now() - interval '10 minutes'";
    /** The SET clause that marks a PC {@code rekey_due} with a new generation. */
    private static final String MARK_REKEY = "rekey_due = true, rekey_gen = rekey_gen + 1";
    private static final int MAX_JOINS_PER_PC = 3;
    private static final int MAX_JOINS_PER_ACCOUNT = 10;

    @FunctionalInterface
    private interface Work<T> {
        T run(Connection c) throws SQLException;
    }

    /** Runs {@code work} in one transaction on one connection: it commits, or it rolls back and rethrows. */
    private <T> T tx(String what, Work<T> work) {
        try (Slot slot = slot(); Connection c = connect()) {
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                try {
                    c.rollback();
                } catch (SQLException suppressed) {
                    e.addSuppressed(suppressed);
                }
                throw e;
            }
        } catch (SQLException e) {
            throw new StoreException(what, e);
        }
    }

    private static int exec(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, params);
            return q.executeUpdate();
        }
    }

    private static void bind(PreparedStatement q, Object... params) throws SQLException {
        for (int i = 0; i < params.length; i++) {
            if (params[i] == null) q.setNull(i + 1, java.sql.Types.NULL);
            else q.setObject(i + 1, params[i]);
        }
    }

    private static List<String> strings(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, params);
            List<String> out = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) out.add(rows.getString(1));
            }
            return out;
        }
    }

    private static boolean exists(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, params);
            try (ResultSet rows = q.executeQuery()) {
                return rows.next() && rows.getBoolean(1);
            }
        }
    }

    private static void upsertAccount(Connection c, String uid) throws SQLException {
        exec(c, "insert into pilot.accounts (uid) values (?) on conflict (uid) do update set last_seen = now()", uid);
    }

    @Override
    public void touchAccount(String uid) {
        update("insert into pilot.accounts (uid) values (?) on conflict (uid) do update set last_seen = now()", uid);
    }

    @Override
    public boolean claimPc(String pcId, String uid, String name) {
        return tx("Cannot claim a PC", c -> {
            int claimed = exec(c, "update pilot.pcs set owner_uid = ?, name = ? where pc_id = ? "
                    + "and (owner_uid is null or owner_uid = ?)", uid, name, pcId, uid);
            if (claimed == 0) return false;
            upsertAccount(c, uid);
            return true;
        });
    }

    @Override
    public void releasePc(String pcId, String uid) {
        tx("Cannot release a PC", c -> {
            int released = exec(c, "update pilot.pcs set owner_uid = null, name = null, " + MARK_REKEY
                    + " where pc_id = ? and owner_uid = ?", pcId, uid);
            if (released > 0) dropPcTies(c, pcId);
            return null;
        });
    }

    /** A PC with no owner holds no approvals, join requests or sealed pairings. */
    private static void dropPcTies(Connection c, String pcId) throws SQLException {
        exec(c, "delete from pilot.device_approvals where pc_id = ?", pcId);
        exec(c, "delete from pilot.join_requests where pc_id = ?", pcId);
        exec(c, "delete from pilot.sealed_pairings where pc_id = ?", pcId);
    }

    @Override
    public List<PcRow> pcsOf(String uid, String deviceId) {
        String sql = """
                select p.pc_id, coalesce(p.name, ''),
                       exists (select 1 from pilot.device_approvals a
                               join pilot.devices d on d.device_id = a.device_id
                               where a.pc_id = p.pc_id and a.device_id = ? and d.uid = ?)
                from pilot.pcs p where p.owner_uid = ? order by p.created, p.pc_id""";
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, deviceId, uid, uid);
            List<PcRow> out = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) out.add(new PcRow(rows.getString(1), rows.getString(2), rows.getBoolean(3)));
            }
            return out;
        } catch (SQLException e) {
            throw new StoreException("Cannot list PCs", e);
        }
    }

    /**
     * One transaction. The account row is written (and so locked) first, so two adds of one account never pass the
     * cap together.
     */
    @Override
    public Optional<String> addDevice(String uid, byte[] publicKey, String name) {
        String deviceId = Ids.deviceId();
        return tx("Cannot add a device", c -> {
            upsertAccount(c, uid);
            strings(c, "select uid from pilot.accounts where uid = ? for update", uid);
            if (count(c, "select count(*) from pilot.devices where uid = ?", uid) >= MAX_DEVICES_PER_ACCOUNT) {
                return Optional.<String>empty();
            }
            exec(c, "insert into pilot.devices (device_id, uid, public_key, name) values (?, ?, ?, ?)",
                    deviceId, uid, publicKey, name);
            return Optional.of(deviceId);
        });
    }

    @Override
    public List<DeviceRow> devicesOf(String uid) {
        String sql = "select device_id, name, public_key, last_seen from pilot.devices where uid = ? "
                + "order by created, device_id";
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            q.setString(1, uid);
            List<DeviceRow> out = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) {
                    out.add(new DeviceRow(rows.getString(1), rows.getString(2), rows.getBytes(3),
                            rows.getTimestamp(4).toInstant()));
                }
            }
            return out;
        } catch (SQLException e) {
            throw new StoreException("Cannot list devices", e);
        }
    }

    @Override
    public List<String> removeDevice(String uid, String deviceId) {
        return tx("Cannot remove a device", c -> {
            List<String> pcIds = strings(c, "select a.pc_id from pilot.device_approvals a "
                    + "join pilot.devices d on d.device_id = a.device_id where a.device_id = ? and d.uid = ?",
                    deviceId, uid);
            if (exec(c, "delete from pilot.devices where device_id = ? and uid = ?", deviceId, uid) == 0) {
                return List.of();
            }
            if (!pcIds.isEmpty()) {
                try (PreparedStatement q = c.prepareStatement(
                        "update pilot.pcs set " + MARK_REKEY + " where pc_id = any (?)")) {
                    q.setArray(1, c.createArrayOf("text", pcIds.toArray()));
                    q.executeUpdate();
                }
            }
            return pcIds;
        });
    }

    @Override
    public void approve(String pcId, String deviceId) {
        update(APPROVE_SQL, pcId, deviceId);
    }

    private static final String APPROVE_SQL = "insert into pilot.device_approvals (pc_id, device_id) "
            + "select p.pc_id, d.device_id from pilot.pcs p join pilot.devices d on d.uid = p.owner_uid "
            + "where p.pc_id = ? and d.device_id = ? on conflict do nothing";

    private static void approveIn(Connection c, String pcId, String deviceId) throws SQLException {
        exec(c, APPROVE_SQL, pcId, deviceId);
    }

    @Override
    public boolean isApproved(String pcId, String deviceId) {
        try (Slot slot = slot(); Connection c = connect()) {
            return exists(c, "select exists (select 1 from pilot.device_approvals where pc_id = ? and device_id = ?)",
                    pcId, deviceId);
        } catch (SQLException e) {
            throw new StoreException("Cannot read approvals", e);
        }
    }

    /**
     * One transaction. The account row is locked first, so two asks of one account (and so of one PC: only its
     * owner's devices ask for it) never pass the caps together.
     */
    @Override
    public Optional<JoinRow> addJoin(String uid, String pcId, String deviceId, byte[] commit) {
        return tx("Cannot add a join request", c -> {
            if (strings(c, "select uid from pilot.accounts where uid = ? for update", uid).isEmpty()) {
                return Optional.<JoinRow>empty();
            }
            return addJoinLocked(c, uid, pcId, deviceId, commit);
        });
    }

    private Optional<JoinRow> addJoinLocked(Connection c, String uid, String pcId, String deviceId, byte[] commit)
            throws SQLException {
        // The device and the PC must both be this uid's.
        String name;
        byte[] key;
        try (PreparedStatement q = c.prepareStatement("select d.name, d.public_key from pilot.devices d "
                + "join pilot.pcs p on p.owner_uid = d.uid where d.uid = ? and d.device_id = ? and p.pc_id = ?")) {
            bind(q, uid, deviceId, pcId);
            try (ResultSet rows = q.executeQuery()) {
                if (!rows.next()) return Optional.empty();
                name = rows.getString(1);
                key = rows.getBytes(2);
            }
        }
        try (PreparedStatement q = c.prepareStatement("select id, created, commitment, opener, revealed "
                + "from pilot.join_requests where pc_id = ? and device_id = ? and " + JOIN_LIVE
                + " order by created limit 1 for update")) {
            bind(q, pcId, deviceId);
            try (ResultSet rows = q.executeQuery()) {
                if (rows.next()) {
                    String requestId = rows.getString(1);
                    String opener = rows.getString(4);
                    byte[] kept = rows.getBytes(3);
                    if (opener == null) {           // nobody opened it: the new commit replaces the old
                        exec(c, "update pilot.join_requests set commitment = ? where id = ?", commit, requestId);
                        kept = commit.clone();
                    }
                    return Optional.of(new JoinRow(requestId, pcId, deviceId, name, key, kept, opener,
                            rows.getBoolean(5), rows.getTimestamp(2).toInstant()));
                }
            }
        }
        if (count(c, "select count(*) from pilot.join_requests where pc_id = ? and " + JOIN_LIVE, pcId)
                >= MAX_JOINS_PER_PC) {
            return Optional.empty();
        }
        if (count(c, "select count(*) from pilot.join_requests r join pilot.devices d on d.device_id = r.device_id "
                + "where d.uid = ? and r." + JOIN_LIVE, uid) >= MAX_JOINS_PER_ACCOUNT) {
            return Optional.empty();
        }
        String requestId = Ids.joinId();
        try (PreparedStatement q = c.prepareStatement("insert into pilot.join_requests (id, pc_id, device_id, "
                + "commitment) values (?, ?, ?, ?) returning created")) {
            bind(q, requestId, pcId, deviceId, commit);
            try (ResultSet rows = q.executeQuery()) {
                rows.next();
                return Optional.of(new JoinRow(requestId, pcId, deviceId, name, key, commit.clone(), null, false,
                        rows.getTimestamp(1).toInstant()));
            }
        }
    }

    private static int count(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, params);
            try (ResultSet rows = q.executeQuery()) {
                rows.next();
                return rows.getInt(1);
            }
        }
    }

    @Override
    public boolean openJoin(String pcId, String requestId, String opener) {
        return tx("Cannot open a join request", c -> exec(c, "update pilot.join_requests set opener = ? "
                + "where id = ? and pc_id = ? and opener is null and " + JOIN_LIVE, opener, requestId, pcId) == 1);
    }

    @Override
    public Optional<String> revealJoin(String pcId, String requestId, String deviceId) {
        return tx("Cannot reveal a join request", c -> strings(c, "update pilot.join_requests set revealed = true "
                        + "where id = ? and pc_id = ? and device_id = ? and opener is not null and not revealed and "
                        + JOIN_LIVE + " returning opener", requestId, pcId, deviceId).stream().findFirst());
    }

    @Override
    public Optional<String> answerJoin(String pcId, String requestId, String opener, boolean approved) {
        return tx("Cannot answer a join request", c -> {
            List<String> devices = strings(c, "delete from pilot.join_requests where id = ? and pc_id = ? and "
                    + "opener = ? and (revealed or not ?) and " + JOIN_LIVE + " returning device_id",
                    requestId, pcId, opener, approved);
            if (devices.isEmpty()) return Optional.<String>empty();
            if (approved) approveIn(c, pcId, devices.get(0));
            return Optional.of(devices.get(0));
        });
    }

    @Override
    public Optional<String> dropOpenedJoin(String pcId, String requestId, String opener) {
        return tx("Cannot drop a join request", c -> strings(c, "delete from pilot.join_requests where id = ? and "
                + "pc_id = ? and opener = ? and " + JOIN_LIVE + " returning device_id", requestId, pcId, opener)
                .stream().findFirst());
    }

    @Override
    public Optional<JoinRow> joinOf(String uid, String requestId) {
        String sql = "select r.pc_id, r.device_id, d.name, d.public_key, r.created, r.commitment, r.opener, "
                + "r.revealed from pilot.join_requests r "
                + "join pilot.devices d on d.device_id = r.device_id "
                + "join pilot.pcs p on p.pc_id = r.pc_id and p.owner_uid = d.uid "
                + "where r.id = ? and d.uid = ? and r." + JOIN_LIVE;
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            bind(q, requestId, uid);
            try (ResultSet rows = q.executeQuery()) {
                if (!rows.next()) return Optional.empty();
                return Optional.of(new JoinRow(requestId, rows.getString(1), rows.getString(2), rows.getString(3),
                        rows.getBytes(4), rows.getBytes(6), rows.getString(7), rows.getBoolean(8),
                        rows.getTimestamp(5).toInstant()));
            }
        } catch (SQLException e) {
            throw new StoreException("Cannot read a join request", e);
        }
    }

    @Override
    public Optional<String> ownerOf(String pcId) {
        try (Slot slot = slot(); Connection c = connect()) {
            List<String> owner = strings(c, "select owner_uid from pilot.pcs where pc_id = ? and owner_uid is not null",
                    pcId);
            return owner.isEmpty() ? Optional.empty() : Optional.of(owner.get(0));
        } catch (SQLException e) {
            throw new StoreException("Cannot read a PC", e);
        }
    }

    @Override
    public List<DeviceRow> approvedDevices(String pcId) {
        String sql = "select d.device_id, d.name, d.public_key, d.last_seen from pilot.device_approvals a "
                + "join pilot.devices d on d.device_id = a.device_id "
                + "join pilot.pcs p on p.pc_id = a.pc_id and p.owner_uid = d.uid "
                + "where a.pc_id = ? order by d.device_id";
        try (Slot slot = slot(); Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            q.setString(1, pcId);
            List<DeviceRow> out = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) {
                    out.add(new DeviceRow(rows.getString(1), rows.getString(2), rows.getBytes(3),
                            rows.getTimestamp(4).toInstant()));
                }
            }
            return out;
        } catch (SQLException e) {
            throw new StoreException("Cannot list approved devices", e);
        }
    }

    @Override
    public void putSealed(String pcId, String deviceId, byte[] blob) {
        update("insert into pilot.sealed_pairings (pc_id, device_id, blob) select ?, ?, ? "
                + "where exists (select 1 from pilot.device_approvals where pc_id = ? and device_id = ?) "
                + "on conflict (pc_id, device_id) do update set blob = excluded.blob, created = now()",
                pcId, deviceId, blob, pcId, deviceId);
    }

    @Override
    public List<Map.Entry<String, byte[]>> sealedFor(String uid, String deviceId) {
        try (Slot slot = slot(); Connection c = connect();
             PreparedStatement q = c.prepareStatement(
                     "select sp.pc_id, sp.blob from pilot.sealed_pairings sp "
                             + "join pilot.devices d on d.device_id = sp.device_id "
                             + "where d.uid = ? and sp.device_id = ? order by sp.pc_id")) {
            q.setString(1, uid);
            q.setString(2, deviceId);
            List<Map.Entry<String, byte[]>> out = new ArrayList<>();
            try (ResultSet rows = q.executeQuery()) {
                while (rows.next()) out.add(Map.entry(rows.getString(1), rows.getBytes(2)));
            }
            return out;
        } catch (SQLException e) {
            throw new StoreException("Cannot read sealed pairings", e);
        }
    }

    @Override
    public boolean ackSealed(String uid, String deviceId, String pcId, byte[] stamp) {
        try (Slot slot = slot(); Connection c = connect()) {
            return exec(c, "delete from pilot.sealed_pairings sp using pilot.devices d "
                    + "where d.device_id = sp.device_id and d.uid = ? and sp.device_id = ? and sp.pc_id = ? "
                    + "and substring(sha256(sp.blob) from 1 for " + STAMP_BYTES + ") = ?",
                    uid, deviceId, pcId, stamp) > 0;
        } catch (SQLException e) {
            throw new StoreException("Cannot delete a sealed pairing", e);
        }
    }

    @Override
    public java.util.OptionalLong rekeyGeneration(String pcId) {
        try (Slot slot = slot(); Connection c = connect();
             PreparedStatement q = c.prepareStatement(
                     "select rekey_gen from pilot.pcs where pc_id = ? and rekey_due")) {
            q.setString(1, pcId);
            try (ResultSet rows = q.executeQuery()) {
                return rows.next() ? java.util.OptionalLong.of(rows.getLong(1)) : java.util.OptionalLong.empty();
            }
        } catch (SQLException e) {
            throw new StoreException("Cannot read a PC", e);
        }
    }

    @Override
    public boolean clearRekeyDue(String pcId, long generation) {
        try (Slot slot = slot(); Connection c = connect()) {
            return exec(c, "update pilot.pcs set rekey_due = false where pc_id = ? and rekey_due and rekey_gen = ?",
                    pcId, generation) > 0;
        } catch (SQLException e) {
            throw new StoreException("Cannot write to the database", e);
        }
    }

    @Override
    public List<String> deleteAccount(String uid) {
        return tx("Cannot delete an account", c -> {
            List<String> pcIds = releaseOwnedBy(c, "owner_uid = ?", uid);
            exec(c, "delete from pilot.accounts where uid = ?", uid);   // devices and what hangs on them cascade
            return pcIds;
        });
    }

    /** Frees every PC matching the condition and marks it {@code rekey_due}; returns their ids. */
    private static List<String> releaseOwnedBy(Connection c, String condition, Object... params) throws SQLException {
        List<String> pcIds = strings(c, "update pilot.pcs set owner_uid = null, name = null, " + MARK_REKEY
                + " where " + condition + " returning pc_id", params);
        for (String pcId : pcIds) dropPcTies(c, pcId);
        return pcIds;
    }

    @Override
    public int expire(Instant now) {
        Timestamp joinCutoff = Timestamp.from(now.minus(JOIN_TTL));
        Timestamp sealedCutoff = Timestamp.from(now.minus(SEALED_TTL));
        Timestamp accountCutoff = Timestamp.from(now.minus(ACCOUNT_TTL));
        return tx("Cannot expire account data", c -> {
            int gone = exec(c, "delete from pilot.join_requests where created < ?", joinCutoff);
            gone += exec(c, "delete from pilot.sealed_pairings where created < ?", sealedCutoff);
            releaseOwnedBy(c, "owner_uid in (select uid from pilot.accounts where last_seen < ?)", accountCutoff);
            return gone + exec(c, "delete from pilot.accounts where last_seen < ?", accountCutoff);
        });
    }

    static final Duration JOIN_TTL = Duration.ofMinutes(10);
    static final Duration SEALED_TTL = Duration.ofDays(30);
    static final Duration ACCOUNT_TTL = Duration.ofDays(2 * 365);
}
