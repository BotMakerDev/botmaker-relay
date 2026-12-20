// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.nio.file.Path;
import java.util.Map;

/**
 * What the relay is told by its environment. The two {@code *File} fields are paths only: the secrets they point to
 * are read where they are used, never here, and never logged.
 *
 * @param port                 the port Jetty binds on 127.0.0.1 ({@code RELAY_PORT}, 8095)
 * @param databaseUrl          the Postgres JDBC URL ({@code RELAY_DB_URL})
 * @param databaseUser         the Postgres user ({@code RELAY_DB_USER})
 * @param databasePasswordFile file holding the Postgres password ({@code RELAY_DB_PASSWORD_FILE})
 * @param fcmKeyFile           file holding the FCM service-account key ({@code RELAY_FCM_KEY_FILE}), or null: no push
 * @param totalMbit            the cap on all data sockets together, in Mbit/s ({@code RELAY_TOTAL_MBIT}, 150)
 * @param trustedProxy         the one address whose forwarded-client header is believed ({@code RELAY_TRUSTED_PROXY},
 *                             127.0.0.1)
 */
public record RelayConfig(int port, String databaseUrl, String databaseUser, Path databasePasswordFile,
                          Path fcmKeyFile, int totalMbit, String trustedProxy) {

    static final int DEFAULT_PORT = 8095;
    static final int DEFAULT_TOTAL_MBIT = 150;
    static final String DEFAULT_TRUSTED_PROXY = "127.0.0.1";

    /** Reads the configuration from {@code env}; throws {@link IllegalArgumentException} naming what is wrong. */
    public static RelayConfig fromEnv(Map<String, String> env) {
        return new RelayConfig(
                number(env, "RELAY_PORT", DEFAULT_PORT),
                required(env, "RELAY_DB_URL"),
                required(env, "RELAY_DB_USER"),
                Path.of(required(env, "RELAY_DB_PASSWORD_FILE")),
                optional(env, "RELAY_FCM_KEY_FILE") == null ? null : Path.of(optional(env, "RELAY_FCM_KEY_FILE")),
                number(env, "RELAY_TOTAL_MBIT", DEFAULT_TOTAL_MBIT),
                optional(env, "RELAY_TRUSTED_PROXY") == null ? DEFAULT_TRUSTED_PROXY
                        : optional(env, "RELAY_TRUSTED_PROXY"));
    }

    private static String optional(Map<String, String> env, String name) {
        String value = env.get(name);
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String required(Map<String, String> env, String name) {
        String value = optional(env, name);
        if (value == null) throw new IllegalArgumentException("Missing environment variable " + name);
        return value;
    }

    private static int number(Map<String, String> env, String name, int fallback) {
        String value = optional(env, name);
        if (value == null) return fallback;
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Environment variable " + name + " is not a number");
        }
    }
}
