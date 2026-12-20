// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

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
        RelayServer server = new RelayServer(config);
        CountDownLatch stopped = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                server.close();
            } catch (Exception e) {
                System.err.println("Stop failed: " + e.getMessage());
            } finally {
                stopped.countDown();
            }
        }, "relay-shutdown"));
        server.start();
        stopped.await();
    }
}
