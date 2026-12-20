// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

/**
 * {@code GET /relay/pc/{connId}}: the PC's end of one phone's pipe, opened after the PC was told
 * {@code incoming{connId}}. The upgrade checked the PC's secret and that the {@code connId} is this PC's.
 */
public final class DataSocket extends PipeEnd {

    final String connId;

    // Set by Pairings under its lock when the socket opens; null if no phone waited.
    PhoneSocket phone;

    DataSocket(Pairings pairings, String pcId, String connId) {
        super(pairings, pcId);
        this.connId = connId;
    }

    @Override
    void opened() {
        pairings.dataOpened(this);
    }
}
