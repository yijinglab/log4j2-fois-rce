package io.logrelay.collector;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

final class Metrics {
    final AtomicInteger frames = new AtomicInteger();
    final AtomicInteger accepted = new AtomicInteger();
    final AtomicInteger rejected = new AtomicInteger();
    final AtomicLong lastEventAt = new AtomicLong();
    volatile String lastMessage = "";
    final long startedAt = System.currentTimeMillis();

    long uptimeMillis() {
        return System.currentTimeMillis() - startedAt;
    }
}
