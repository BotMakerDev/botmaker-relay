// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ClientIpTest {

    @Test
    void trustedPeerGivesTheLastHopOfForwardedFor() {
        assertEquals("203.0.113.9", ClientIp.of("127.0.0.1", List.of("203.0.113.9"), "127.0.0.1"));
        assertEquals("203.0.113.9", ClientIp.of("127.0.0.1", List.of("1.1.1.1, 203.0.113.9"), "127.0.0.1"));
        assertEquals("203.0.113.9", ClientIp.of("127.0.0.1", List.of("1.1.1.1", "2.2.2.2, 203.0.113.9 "),
                "127.0.0.1"));
    }

    @Test
    void trustedPeerWithoutTheHeaderIsItself() {
        assertEquals("127.0.0.1", ClientIp.of("127.0.0.1", List.of(), "127.0.0.1"));
        assertEquals("127.0.0.1", ClientIp.of("127.0.0.1", List.of(" "), "127.0.0.1"));
    }

    @Test
    void anyOtherPeerIsItselfWhateverTheHeaderSays() {
        assertEquals("198.51.100.4", ClientIp.of("198.51.100.4", List.of("203.0.113.9"), "127.0.0.1"));
    }
}
