/**
 * Bounded in-memory TTL cache with LRU-style eviction.
 */
export function createTtlCache({ maxEntries = 500, defaultTtlMs = 300_000 } = {}) {
    const store = new Map();
    let hits = 0;
    let misses = 0;

    function isExpired(entry, now) {
        return now >= entry.expiresAt;
    }

    function purgeExpired(now = Date.now()) {
        for (const [key, entry] of store.entries()) {
            if (isExpired(entry, now)) {
                store.delete(key);
            }
        }
    }

    function get(key, now = Date.now()) {
        const entry = store.get(key);
        if (!entry) {
            misses += 1;
            return undefined;
        }
        if (isExpired(entry, now)) {
            store.delete(key);
            misses += 1;
            return undefined;
        }
        // Refresh insertion order for LRU behavior
        store.delete(key);
        store.set(key, entry);
        hits += 1;
        return entry.value;
    }

    function set(key, value, ttlMs = defaultTtlMs, now = Date.now()) {
        if (typeof ttlMs !== "number" || ttlMs <= 0) {
            return;
        }
        if (store.has(key)) {
            store.delete(key);
        } else if (store.size >= maxEntries) {
            purgeExpired(now);
            if (store.size >= maxEntries) {
                const oldestKey = store.keys().next().value;
                if (oldestKey !== undefined) {
                    store.delete(oldestKey);
                }
            }
        }
        store.set(key, {
            value,
            expiresAt: now + ttlMs
        });
    }

    function del(key) {
        return store.delete(key);
    }

    function clear() {
        store.clear();
        hits = 0;
        misses = 0;
    }

    function size() {
        return store.size;
    }

    function stats() {
        return {
            size: store.size,
            maxEntries,
            hits,
            misses
        };
    }

    return {
        get,
        set,
        delete: del,
        clear,
        size,
        stats,
        purgeExpired
    };
}
