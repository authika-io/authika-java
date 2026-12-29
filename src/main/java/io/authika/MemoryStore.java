package io.authika;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** Keeps up to 10000 pending sign-ins of one process and drops the oldest beyond that. */
public final class MemoryStore implements TransactionStore {
    private static final int CAPACITY = 10000;

    private record Entry(Pending value, long until) {}

    private final Map<String, Entry> entries = new LinkedHashMap<>();

    /** Create an empty store. */
    public MemoryStore() {}

    @Override
    public synchronized void put(String key, Pending value, Duration lifetime) {
        long now = System.nanoTime();
        // Entries expire in insertion order because every one has the same lifetime.
        var oldest = entries.values().iterator();
        while (oldest.hasNext() && (oldest.next().until - now <= 0 || entries.size() >= CAPACITY)) oldest.remove();
        entries.put(key, new Entry(value, now + lifetime.toNanos()));
    }

    @Override
    public synchronized Pending take(String key) {
        var entry = entries.remove(key);
        return entry != null && entry.until - System.nanoTime() > 0 ? entry.value : null;
    }
}
