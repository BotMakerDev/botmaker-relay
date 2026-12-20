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

/**
 * The {@link Store} in Postgres, schema {@code pilot}. It opens a connection for each call: the relay's few
 * database calls (a registration, a token, a daily cleanup) do not need a pool yet.
 */
public final class PostgresStore implements Store {

    /** A database that does not answer must not hold a request thread: seconds, as the pgjdbc properties take them. */
    static final int CONNECT_TIMEOUT_SECONDS = 5;
    static final int SOCKET_TIMEOUT_SECONDS = 15;

    private final String url;
    private final String user;
    private final String password;

    /** Connects once to check the database answers, and creates the schema when it is absent. */
    public PostgresStore(String url, String user, String password) {
        this.url = url;
        this.user = user;
        this.password = password;
        try (Connection c = connect(); Statement s = c.createStatement()) {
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
        try (Connection c = connect();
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
    public void addPushTarget(String pcId, String fcmToken) {
        update("insert into pilot.push_targets (fcm_token, pc_id) values (?, ?) "
                + "on conflict (fcm_token) do update set pc_id = excluded.pc_id, last_seen = now()", fcmToken, pcId);
    }

    @Override
    public List<String> pushTargets(String pcId) {
        try (Connection c = connect();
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
    public void removePushTargets(String pcId) {
        update("delete from pilot.push_targets where pc_id = ?", pcId);
    }

    @Override
    public int deleteUnseenSince(Instant cutoff) {
        return update("delete from pilot.pcs where last_seen < ?", Timestamp.from(cutoff));
    }

    private int update(String sql, Object... params) {
        try (Connection c = connect(); PreparedStatement q = c.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) q.setObject(i + 1, params[i]);
            return q.executeUpdate();
        } catch (SQLException e) {
            throw new StoreException("Cannot write to the database", e);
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

    private static String schemaSql() {
        try (InputStream in = PostgresStore.class.getResourceAsStream("/schema-v1.sql")) {
            if (in == null) throw new StoreException("schema-v1.sql is missing from the jar", null);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new StoreException("Cannot read schema-v1.sql", e);
        }
    }
}
