import logger from "../utils/logger.js";

export function createRateLimiter(options = {}) {
    const windowMs = options.windowMs || 15 * 60 * 1000;
    const max = options.max || 100;
    const maxKeys = options.maxKeys || Number(process.env.RATE_LIMIT_MAX_KEYS) || 10000;
    const message = options.message || "Too many requests, please try again later.";
    const store = options.store || null;
    const keyGenerator =
        options.keyGenerator ||
        ((req) => req.ip || req.socket?.remoteAddress || "global");

    const hits = new Map();

    function cleanupExpired(now = Date.now()) {
        for (const [key, record] of hits.entries()) {
            if (now > record.resetTime) {
                hits.delete(key);
            }
        }
    }

    const interval = setInterval(() => {
        cleanupExpired();
    }, Math.min(windowMs, 60000));

    if (interval.unref) interval.unref();

    const limiter = async function rateLimiter(req, res, next) {
        if (
            process.env.NODE_ENV === "test" ||
            process.env.DISABLE_RATE_LIMIT === "true"
        ) {
            return next();
        }

        const key = keyGenerator(req);
        const now = Date.now();
        let record = null;

        if (store && typeof store.increment === "function") {
            try {
                record = await store.increment(key, windowMs);
            } catch (err) {
                logger.warn({ err: err?.message }, "External rate-limit store failed; falling back to in-memory limiter");
                record = null;
            }
        }

        if (!record) {
            record = hits.get(key);

            if (!record || now > record.resetTime) {
                // If new key and capacity reached, clean expired entries first
                if (!record && hits.size >= maxKeys) {
                    cleanupExpired(now);
                }

                // If still at capacity, do NOT evict active client buckets (prevents bypass).
                // Reject new key safely with 429 to protect server memory.
                if (!record && hits.size >= maxKeys) {
                    res.setHeader("Retry-After", 60);
                    return res.status(429).json({ message });
                }

                record = { count: 1, resetTime: now + windowMs };
                hits.set(key, record);
            } else {
                record.count += 1;
            }
        }

        const remaining = Math.max(0, max - record.count);
        const resetSeconds = Math.max(1, Math.ceil((record.resetTime - now) / 1000));

        res.setHeader("X-RateLimit-Limit", max);
        res.setHeader("X-RateLimit-Remaining", remaining);
        res.setHeader("X-RateLimit-Reset", resetSeconds);

        if (record.count > max) {
            res.setHeader("Retry-After", resetSeconds);
            return res.status(429).json({ message });
        }

        next();
    };

    limiter.hits = hits;
    limiter.maxKeys = maxKeys;
    limiter.cleanupExpired = cleanupExpired;
    limiter.destroy = () => clearInterval(interval);

    return limiter;
}

export const authRateLimiter = createRateLimiter({
    max: Number(process.env.AUTH_RATE_LIMIT_MAX) || 30,
    windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
    message: "Too many authentication attempts, please try again later."
});

export const scanRateLimiter = createRateLimiter({
    max: Number(process.env.SCAN_RATE_LIMIT_MAX) || 60,
    windowMs: Number(process.env.SCAN_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
    message: "Too many scan requests, please try again later."
});

export default { createRateLimiter, authRateLimiter, scanRateLimiter };
