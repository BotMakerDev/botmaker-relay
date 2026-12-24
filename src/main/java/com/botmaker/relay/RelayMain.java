// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.push.FcmSender;
import com.botmaker.relay.push.NoPush;
import com.botmaker.relay.push.PushSender;
import com.botmaker.relay.store.PostgresStore;
import com.botmaker.relay.store.StoreException;

import java.io.IOException;
import java.nio.file.Files;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/** Starts the relay from its environment and runs until the process is stopped. */
public final class RelayMain {

    private RelayMain() {
    }

    public static void main(String[] args) throws Exception {
        RelayConfig config;
        try {
            config = RelayConfig.fromEnv(System.getenv());
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            System.exit(2);
            return;
        }
        String password;
        try {
            // Read here and handed to the driver; its content is never logged or printed.
            password = Files.readString(config.databasePasswordFile()).strip();
        } catch (IOException e) {
            System.err.println("Cannot read the database password file " + config.databasePasswordFile());
            System.exit(2);
            return;
        }
        PostgresStore store;
        try {
            store = new PostgresStore(config.databaseUrl(), config.databaseUser(), password);
        } catch (StoreException e) {
            // One line, no stack trace: the cause can name the host and the user, never the password.
            System.err.println(startFailure(e));
            System.exit(2);
            return;
        }
        PushSender push;
        if (config.fcmKeyFile() == null) {
            push = new NoPush();
            RelayServer.log("push-disabled", Map.of("reason", "RELAY_FCM_KEY_FILE is not set"));
        } else {
            try {
                // Read here, so a wrong key stops the start; the key itself is never logged or printed.
                push = new FcmSender(config.fcmKeyFile());
            } catch (IOException | IllegalArgumentException e) {
                System.err.println("Cannot use the FCM key file " + config.fcmKeyFile() + ": "
                        + (e instanceof IllegalArgumentException ? e.getMessage() : e.getClass().getSimpleName()));
                System.exit(2);
                return;
            }
        }
        RelayServer server = new RelayServer(config, store, push);
        CountDownLatch stopped = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                server.close();
            } catch (Exception e) {
                System.err.println("Stop failed: " + e.getMessage());
            } finally {
                store.close();                           // after the server: its last calls still need the database
                stopped.countDown();
            }
        }, "relay-shutdown"));
        server.start();
        stopped.await();
    }

    /**
     * The store's failure as one line: its message, then its cause's message, or the cause's class when that has
     * none. Line breaks in either become spaces, so a log reader sees one line per failure.
     */
    static String startFailure(StoreException e) {
        Throwable cause = e.getCause();
        String line = e.getMessage();
        if (cause != null) line += ": " + (cause.getMessage() == null ? cause.getClass().getName() : cause.getMessage());
        return line.replaceAll("\\s*\\R\\s*", " ").strip();
    }
}
