// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.PostgresStore;
import com.botmaker.relay.store.Store;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/** One PostgreSQL for the socket tests that run again on the real store; each test starts on an empty schema. */
final class PostgresStores {

    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17");

    /** The store of the test before: its relay is stopped, so its connections go when the next test asks for a store. */
    private static PostgresStore last;

    private PostgresStores() {
    }

    static synchronized Store fresh() throws Exception {
        if (!POSTGRES.isRunning()) POSTGRES.start();
        if (last != null) last.close();
        try (Connection c = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(),
                POSTGRES.getPassword()); Statement s = c.createStatement()) {
            s.execute("drop schema if exists pilot cascade");
        }
        last = new PostgresStore(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
        return last;
    }
}
