// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * A few single threads, each with a bounded queue; work for one key always runs on the same thread, so it runs in
 * the order it was submitted. A full queue refuses: {@link #submit} answers false and the caller tells the sender.
 */
final class StripedWork implements AutoCloseable {

    private final ThreadPoolExecutor[] stripes;

    StripedWork(int count, int queue, String name) {
        stripes = new ThreadPoolExecutor[count];
        for (int i = 0; i < count; i++) {
            String thread = name + "-" + i;
            stripes[i] = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(queue),
                    task -> {
                        Thread t = new Thread(task, thread);
                        t.setDaemon(true);
                        return t;
                    });
        }
    }

    /** Queues {@code task} on {@code key}'s thread; false when that queue is full or the work is stopped. */
    boolean submit(String key, Runnable task) {
        try {
            stripes[Math.floorMod(key.hashCode(), stripes.length)].execute(task);
            return true;
        } catch (RejectedExecutionException full) {
            return false;
        }
    }

    /** Waits until every task submitted before this call has run; for tests (a full queue throws). */
    void flush() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(stripes.length);
        for (ThreadPoolExecutor stripe : stripes) stripe.execute(done::countDown);
        if (!done.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("a store thread is stuck");
    }

    @Override
    public void close() {
        for (ThreadPoolExecutor stripe : stripes) stripe.shutdownNow();
    }
}
