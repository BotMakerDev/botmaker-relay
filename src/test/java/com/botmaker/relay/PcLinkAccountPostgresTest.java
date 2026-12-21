// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.Store;
import org.testcontainers.junit.jupiter.Testcontainers;

/** Every PC control-socket account test again, the relay on PostgreSQL as in production. */
@Testcontainers(disabledWithoutDocker = true)
class PcLinkAccountPostgresTest extends PcLinkAccountTest {

    @Override
    Store newStore(MutableClock clock) throws Exception {
        return PostgresStores.fresh();
    }
}
