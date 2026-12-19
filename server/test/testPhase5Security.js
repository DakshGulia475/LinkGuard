import test from "node:test";
import assert from "node:assert/strict";
import { Writable } from "node:stream";
import http from "node:http";
import jwt from "jsonwebtoken";
import { app } from "../server.js";
import { createLogger, sanitizeUrlForLog } from "../utils/logger.js";
import resolveHostname, { clearDnsCache } from "../utils/resolveHostname.js";
import { createRateLimiter } from "../middleware/rateLimiter.js";
import authMiddleware from "../middleware/authMiddleware.js";

test("Helmet sets security headers and removes X-Powered-By", async (t) => {
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise((resolve) => server.close(resolve)));

    const { port } = server.address();
    const res = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-powered-by"), null);
});

test("Pino logger redacts secrets, tokens, and URL query parameter values", () => {
    let captured = "";
    const dest = new Writable({
        write(chunk, _enc, cb) {
            captured += chunk.toString();
            cb();
        }
    });

    const log = createLogger({ level: "info", destination: dest });
    log.info(
        {
            password: "super-secret-password",
            token: "eyJhbGciOiJIUzI1NiJ9.secret",
            apiKey: "AIzaSySecretKey123",
            req: { headers: { authorization: "Bearer my-jwt-token" } },
            url: sanitizeUrlForLog("https://user:pass@example.com/reset?token=secret123&code=abc#frag")
        },
        "auth event"
    );

    assert.ok(!captured.includes("super-secret-password"));
    assert.ok(!captured.includes("eyJhbGciOiJIUzI1NiJ9.secret"));
    assert.ok(!captured.includes("AIzaSySecretKey123"));
    assert.ok(!captured.includes("Bearer my-jwt-token"));
    assert.ok(!captured.includes("secret123"));
    assert.ok(!captured.includes("user:pass"));
    assert.ok(captured.includes("[REDACTED]"));
    assert.ok(captured.includes("token=REDACTED"));
});

test("DNS cache caches valid public IPs and never bypasses SSRF validation", async () => {
    clearDnsCache();
    const originalFetch = globalThis.fetch;
    let fetchCount = 0;

    try {
        globalThis.fetch = async (url) => {
            fetchCount += 1;
            const parsed = new URL(url);
            const name = parsed.searchParams.get("name");
            const type = parsed.searchParams.get("type");
            return {
                ok: true,
                json: async () => ({
                    Status: 0,
                    TC: false,
                    Question: [{ name, type: type === "A" ? 1 : 28 }],
                    Answer: type === "A" ? [{ type: 1, data: "93.184.216.34" }] : []
                })
            };
        };

        const first = await resolveHostname("cached.example.com");
        assert.deepEqual(first, ["93.184.216.34"]);
        assert.equal(fetchCount, 2); // A + AAAA

        const second = await resolveHostname("cached.example.com");
        assert.deepEqual(second, ["93.184.216.34"]);
        assert.equal(fetchCount, 2); // Served from cache!

        // Prohibited internal hostnames are still blocked immediately even with cache enabled
        await assert.rejects(
            () => resolveHostname("metadata.google.internal"),
            { code: "DESTINATION_PROHIBITED" }
        );
    } finally {
        clearDnsCache();
        globalThis.fetch = originalFetch;
    }
});

test("Rate limiter fails safely to in-memory enforcement when external store errors", async () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";

    const limiter = createRateLimiter({
        max: 2,
        windowMs: 60_000,
        store: {
            increment: async () => {
                throw new Error("Store unavailable");
            }
        }
    });

    try {
        const makeRes = () => {
            const headers = {};
            return {
                statusCode: 200,
                headers,
                setHeader(k, v) { headers[k] = v; },
                status(code) { this.statusCode = code; return this; },
                json(body) { this.body = body; return this; }
            };
        };

        let nextCalls = 0;
        const req = { ip: "198.51.100.10" };

        await limiter(req, makeRes(), () => { nextCalls += 1; });
        await limiter(req, makeRes(), () => { nextCalls += 1; });
        const thirdRes = makeRes();
        await limiter(req, thirdRes, () => { nextCalls += 1; });

        assert.equal(nextCalls, 2);
        assert.equal(thirdRes.statusCode, 429);
    } finally {
        limiter.destroy();
        process.env.NODE_ENV = prevEnv;
    }
});

test("authMiddleware enforces valid JWT issuer when present", () => {
    const prevSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "test-secret-for-phase5";

    try {
        const badIssuerToken = jwt.sign(
            { userId: "user1", iss: "evil-issuer" },
            process.env.JWT_SECRET,
            { algorithm: "HS256" }
        );
        const missingIssuerToken = jwt.sign(
            { userId: "user1" },
            process.env.JWT_SECRET,
            { algorithm: "HS256" }
        );
        const goodIssuerToken = jwt.sign(
            { userId: "user1" },
            process.env.JWT_SECRET,
            { algorithm: "HS256", issuer: "linkguard" }
        );

        const makeRes = () => ({
            statusCode: 200,
            status(c) { this.statusCode = c; return this; },
            json(b) { this.body = b; return this; }
        });

        const res1 = makeRes();
        let next1 = false;
        authMiddleware({ headers: { authorization: `Bearer ${badIssuerToken}` } }, res1, () => { next1 = true; });
        assert.equal(next1, false);
        assert.equal(res1.statusCode, 401);

        const resMissing = makeRes();
        let nextMissing = false;
        authMiddleware({ headers: { authorization: `Bearer ${missingIssuerToken}` } }, resMissing, () => { nextMissing = true; });
        assert.equal(nextMissing, false);
        assert.equal(resMissing.statusCode, 401);

        const res2 = makeRes();
        let next2 = false;
        const req2 = { headers: { authorization: `Bearer ${goodIssuerToken}` } };
        authMiddleware(req2, res2, () => { next2 = true; });
        assert.equal(next2, true);
        assert.equal(req2.user.id, "user1");
    } finally {
        process.env.JWT_SECRET = prevSecret;
    }
});

test("L-1: Express JSON parser rejects oversized request bodies (> 16kb) with 413", async (t) => {
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise((resolve) => server.close(resolve)));

    const { port } = server.address();
    const oversizedPayload = JSON.stringify({ url: "https://example.com/" + "a".repeat(20 * 1024) });
    const res = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: oversizedPayload
    });
    assert.equal(res.status, 413);
});
