// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

/**
 * {@code GET /relay/pc/{connId}}: the PC's end of one phone's pipe, opened after the PC was told
 * {@code incoming{connId}}. The upgrade checked the PC's secret and that the {@code connId} is this PC's.
 * What this socket receives goes to the phone, so it is the one that is capped: its own bucket and the shared one.
 */
public final class DataSocket extends PipeEnd {

    final String connId;
    private final Throttle own;

    // Set by Pairings under its lock when the socket opens; null if no phone waited.
    PhoneSocket phone;

    DataSocket(Pairings pairings, String pcId, String connId) {
        super(pairings, pcId);
        this.connId = connId;
        this.own = pairings.socketThrottle();
    }

    @Override
    long pace(int bytes) {
        long mine = own.delayNanos(bytes);
        long shared = pairings.chargeTotal(bytes);
        return Math.max(mine, shared);
    }

    @Override
    void opened() {
        pairings.dataOpened(this);
    }
}
