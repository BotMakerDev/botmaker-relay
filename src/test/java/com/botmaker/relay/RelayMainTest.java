// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.StoreException;
import org.junit.jupiter.api.Test;

import java.net.ConnectException;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RelayMainTest {

    @Test
    void startFailureIsOneLine() {
        assertEquals("Cannot open the database: Connection refused to host localhost",
                RelayMain.startFailure(new StoreException("Cannot open the database",
                        new ConnectException("Connection refused\r\n  to host localhost"))));
    }

    @Test
    void aCauseWithoutAMessageIsNamedByItsClass() {
        assertEquals("Cannot open the database: java.lang.IllegalStateException",
                RelayMain.startFailure(new StoreException("Cannot open the database", new IllegalStateException())));
    }

    @Test
    void noCauseIsTheMessageAlone() {
        assertEquals("Cannot open the database x", RelayMain.startFailure(new StoreException("Cannot open\nthe database x", null)));
    }
}
