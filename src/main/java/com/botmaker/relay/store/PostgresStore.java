// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.store;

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
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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
            s.execute(schemaSql());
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

    private Connection connect() throws SQLException {
        Properties props = new Properties();
        props.setProperty("user", user);
        props.setProperty("password", password);
        props.setProperty("connectTimeout", String.valueOf(CONNECT_TIMEOUT_SECONDS));
        props.setProperty("socketTimeout", String.valueOf(SOCKET_TIMEOUT_SECONDS));
        return DriverManager.getConnection(url, props);
    }

    private static String schemaSql() {
        try (InputStream in = PostgresStore.class.getResourceAsStream("/schema-v1.sql")) {
            if (in == null) throw new StoreException("schema-v1.sql is missing from the jar", null);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new StoreException("Cannot read schema-v1.sql", e);
        }
    }
}
