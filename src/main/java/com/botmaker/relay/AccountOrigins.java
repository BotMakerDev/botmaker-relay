// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The web pages that may open the account socket ({@code RELAY_ACCOUNT_ORIGINS}, comma-separated, exact match). A
 * request with no {@code Origin} header is Studio or the app and always passes; a browser always sends one, so a page
 * of another site that would open the socket with a token it got is answered 403 before the upgrade.
 *
 * @param allowed the exact origins allowed, such as {@code https://botmakerhub.com} (no trailing slash)
 */
public record AccountOrigins(Set<String> allowed) {

    /**
     * The BotMaker website, under its domain and under GitHub Pages; the Pilot web client the relay serves; the
     * BotPilot app, whose WebView loads it from {@code https://localhost} (Capacitor's {@code androidScheme}).
     */
    static final List<String> DEFAULTS = List.of("https://botmakerhub.com", "https://www.botmakerhub.com",
            "https://botmakerdev.github.io", "https://pilot.botmakerhub.com", "https://localhost");

    public AccountOrigins {
        allowed = Set.copyOf(allowed);
    }

    /** Reads {@code env}: null or blank gives {@link #DEFAULTS}; otherwise its comma-separated origins, trimmed. */
    public static AccountOrigins parse(String env) {
        if (env == null || env.isBlank()) return new AccountOrigins(Set.copyOf(DEFAULTS));
        return new AccountOrigins(Arrays.stream(env.split(","))
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .collect(Collectors.toSet()));
    }

    /** Whether a request with this {@code Origin} header (null when it has none) may open the account socket. */
    boolean allows(String origin) {
        return origin == null || allowed.contains(origin);
    }
}
