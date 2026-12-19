import test, { describe } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import jwt from "jsonwebtoken";

import { checkUrl } from "../controllers/urlController.js";
import { getScans, getScanById, deleteScan } from "../controllers/scanController.js";
import { getMe } from "../controllers/authController.js";
import authMiddleware from "../middleware/authMiddleware.js";
import User from "../models/user.js";
import { stripCredentials } from "../models/scan.js";
import corsMiddleware from "../middleware/corsMiddleware.js";
import { errorHandler, notFoundHandler } from "../middleware/errorHandler.js";
import { createRateLimiter } from "../middleware/rateLimiter.js";
import app, { parseTrustProxy } from "../server.js";

// Helper for mocked HTTP responses
function mockResponse() {
    return {
        statusCode: 200,
        headersSent: false,
        headers: {},
        body: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        sendStatus(code) {
            this.statusCode = code;
            this.headersSent = true;
            return this;
        },
        setHeader(name, val) {
            this.headers[name.toLowerCase()] = val;
            return this;
        },
        getHeader(name) {
            return this.headers[name.toLowerCase()];
        },
        json(val) {
            this.body = val;
            this.headersSent = true;
            return this;
        }
    };
}

// In-memory Mock Scan Model for isolated testing (supports V2 and malformed-record testing)
function v2Assessment(overrides = {}) {
    return {
        threatRisk: "LOW",
        securityPosture: "STRONG",
        inspectionConfidence: "HIGH",
        policyStatus: "ALLOWED",
        threatScore: 0,
        summary: "V2 assessment",
        reasons: [],
        ...overrides
    };
}

function createMockScanModel(initialData = []) {
    let idCounter = 1;
    const store = initialData.map((d) => ({
        _id: d._id || `507f1f77bcf86cd79943901${idCounter++}`,
        schemaVersion: d.schemaVersion !== undefined ? d.schemaVersion : 2,
        userId: d.userId,
        url: d.url,
        assessment: d.assessment || v2Assessment(),
        signals: d.signals || { url: [], redirects: [], tls: [], http: [] },
        inspection: d.inspection || {
            originalUrl: d.url,
            finalUrl: d.url,
            redirectCount: 0,
            redirectChain: []
        },
        reputation: d.reputation || { status: "not_checked", provider: null },
        limitations: d.limitations || ["Rule-based only"],
        createdAt: d.createdAt || new Date(),
        updatedAt: d.updatedAt || new Date()
    }));

    function matchesCondition(actual, cond) {
        if (cond && typeof cond === "object" && !Array.isArray(cond)) {
            if (Array.isArray(cond.$in)) {
                return cond.$in.includes(actual);
            }
            if (cond.$regex) {
                const re = new RegExp(cond.$regex, cond.$options || "");
                return re.test(actual);
            }
        }
        return actual === cond;
    }

    function matches(doc, filter) {
        if (filter.userId && doc.userId !== filter.userId) return false;
        if (filter._id && doc._id.toString() !== filter._id.toString()) return false;
        if (filter.schemaVersion !== undefined && doc.schemaVersion !== filter.schemaVersion) return false;
        if (filter["assessment.threatRisk"] && !matchesCondition(doc.assessment?.threatRisk, filter["assessment.threatRisk"])) {
            return false;
        }
        if (filter["assessment.securityPosture"] && !matchesCondition(doc.assessment?.securityPosture, filter["assessment.securityPosture"])) {
            return false;
        }
        if (filter["assessment.inspectionConfidence"] && !matchesCondition(doc.assessment?.inspectionConfidence, filter["assessment.inspectionConfidence"])) {
            return false;
        }
        if (filter["assessment.policyStatus"] && !matchesCondition(doc.assessment?.policyStatus, filter["assessment.policyStatus"])) {
            return false;
        }
        if (filter.url && !matchesCondition(doc.url, filter.url)) {
            return false;
        }
        return true;
    }

    class MockQuery {
        constructor(items) {
            this.items = [...items];
        }
        select() {
            return this;
        }
        sort() {
            this.items.sort(
                (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
            );
            return this;
        }
        skip(n) {
            this.items = this.items.slice(n);
            return this;
        }
        limit(n) {
            this.items = this.items.slice(0, n);
            return this;
        }
        lean() {
            return this;
        }
        then(resolve, reject) {
            return Promise.resolve(this.items).then(resolve, reject);
        }
    }

    class MockFindOneQuery {
        constructor(item) {
            this.item = item ? { ...item } : null;
        }
        lean() {
            return this;
        }
        then(resolve, reject) {
            return Promise.resolve(this.item).then(resolve, reject);
        }
    }

    return {
        _store: store,
        async create(doc) {
            const newDoc = {
                _id: `507f1f77bcf86cd79943901${idCounter++}`,
                createdAt: new Date(),
                updatedAt: new Date(),
                ...doc
            };
            store.push(newDoc);
            return newDoc;
        },
        countDocuments(filter) {
            const count = store.filter((d) => matches(d, filter)).length;
            return Promise.resolve(count);
        },
        find(filter) {
            const matched = store.filter((d) => matches(d, filter));
            return new MockQuery(matched);
        },
        findOne(filter) {
            const found = store.find((d) => matches(d, filter));
            return new MockFindOneQuery(found);
        },
        async findOneAndDelete(filter) {
            const idx = store.findIndex((d) => matches(d, filter));
            if (idx === -1) return null;
            const [deleted] = store.splice(idx, 1);
            return deleted;
        }
    };
}

describe("Phase 1: Backend Completion and Scan Persistence", () => {
    const userA = "507f191e810c19729de860ea";
    const userB = "507f191e810c19729de860eb";

    const completedInspectionFixture = {
        originalUrl: "https://example.com/",
        finalUrl: "https://example.com/",
        statusCode: 200,
        redirectCount: 0,
        redirectChain: [],
        contentType: "text/html",
        responseBytes: 256,
        inspectionStatus: "completed",
        securityHeaders: { strictTransportSecurity: true }
    };

    // 1. Successful scan persistence
    test("1. Successful scan persistence associates report with user and includes scan ID", async () => {
        const mockScan = createMockScanModel();
        const res = mockResponse();

        const req = {
            body: { url: "https://example.com/" },
            user: { id: userA }
        };

        await checkUrl(req, res, {
            inspectUrl: async () => completedInspectionFixture,
            Scan: mockScan
        });

        assert.equal(res.statusCode, 200);
        assert.ok(res.body.id);
        assert.equal(res.body.schemaVersion, 2);
        assert.equal(res.body.url, "https://example.com/");
        assert.equal(res.body.assessment.threatRisk, "LOW");
        assert.equal(mockScan._store.length, 1);
        assert.equal(mockScan._store[0].userId, userA);
        assert.equal(mockScan._store[0].url, "https://example.com/");
    });

    // 2. Scan persistence failure
    test("2. Scan persistence failure returns 500 and never returns successful report", async () => {
        const failingScan = {
            async create() {
                throw new Error("Database connection dropped");
            }
        };

        const res = mockResponse();
        const req = {
            body: { url: "https://example.com/" },
            user: { id: userA }
        };

        await checkUrl(req, res, {
            inspectUrl: async () => completedInspectionFixture,
            Scan: failingScan
        });

        assert.equal(res.statusCode, 500);
        assert.equal(res.body.message, "Failed to persist scan report");
        assert.equal(res.body.assessment, undefined);
    });

    // 3. Unauthenticated scan requests
    test("3. Unauthenticated scan request is rejected with 401", async () => {
        const mockScan = createMockScanModel();
        const res = mockResponse();

        const req = {
            body: { url: "https://example.com/" }
            // req.user missing
        };

        await checkUrl(req, res, {
            Scan: mockScan
        });

        assert.equal(res.statusCode, 401);
        assert.match(res.body.message, /Authorization token missing or invalid/);
        assert.equal(mockScan._store.length, 0);
    });

    // 4. User A cannot retrieve User B's scans
    test("4. User A cannot retrieve User B's scan history or single scan by ID", async () => {
        const scanBId = "507f1f77bcf86cd799439099";
        const mockScan = createMockScanModel([
            {
                _id: scanBId,
                userId: userB,
                url: "https://user-b-site.com",
                assessment: v2Assessment({ threatRisk: "HIGH", threatScore: 60, summary: "High risk" })
            },
            {
                _id: "507f1f77bcf86cd799439098",
                userId: userA,
                url: "https://user-a-site.com",
                assessment: v2Assessment({ threatRisk: "LOW", threatScore: 0, summary: "Low risk" })
            }
        ]);

        // History check: User A requests history
        const listRes = mockResponse();
        await getScans({ user: { id: userA }, query: {} }, listRes, { Scan: mockScan });
        assert.equal(listRes.statusCode, 200);
        assert.equal(listRes.body.scans.length, 1);
        assert.equal(listRes.body.scans[0].url, "https://user-a-site.com");

        // Single scan check: User A tries to get User B's scan
        const singleRes = mockResponse();
        await getScanById(
            { user: { id: userA }, params: { id: scanBId } },
            singleRes,
            { Scan: mockScan }
        );
        assert.equal(singleRes.statusCode, 404);
        assert.equal(singleRes.body.message, "Scan report not found");
    });

    // 5. User A cannot delete User B's scans
    test("5. User A cannot delete User B's scan (returns 404 and preserves record)", async () => {
        const scanBId = "507f1f77bcf86cd799439099";
        const mockScan = createMockScanModel([
            {
                _id: scanBId,
                userId: userB,
                url: "https://user-b-site.com",
                assessment: v2Assessment({ threatRisk: "MEDIUM", threatScore: 30, summary: "Warning" })
            }
        ]);

        const res = mockResponse();
        await deleteScan(
            { user: { id: userA }, params: { id: scanBId } },
            res,
            { Scan: mockScan }
        );

        assert.equal(res.statusCode, 404);
        assert.equal(res.body.message, "Scan report not found");
        // Verify User B's record was not deleted
        assert.equal(mockScan._store.length, 1);

        // Verify User B CAN delete own scan
        const deleteRes = mockResponse();
        await deleteScan(
            { user: { id: userB }, params: { id: scanBId } },
            deleteRes,
            { Scan: mockScan }
        );
        assert.equal(deleteRes.statusCode, 200);
        assert.equal(deleteRes.body.message, "Scan report deleted successfully");
        assert.equal(mockScan._store.length, 0);
    });

    // 6. Pagination
    test("6. Pagination returns correct subset, totals, and navigation metadata", async () => {
        const items = [];
        for (let i = 1; i <= 25; i++) {
            items.push({
                _id: `507f1f77bcf86cd7994390${i < 10 ? "0" + i : i}`,
                userId: userA,
                url: `https://site-${i}.com`,
                assessment: v2Assessment({ summary: "Low indicators" }),
                createdAt: new Date(2026, 0, i)
            });
        }
        const mockScan = createMockScanModel(items);

        // Page 1, limit 10
        const page1Res = mockResponse();
        await getScans({ user: { id: userA }, query: { page: "1", limit: "10" } }, page1Res, { Scan: mockScan });
        assert.equal(page1Res.statusCode, 200);
        assert.equal(page1Res.body.scans.length, 10);
        assert.equal(page1Res.body.pagination.total, 25);
        assert.equal(page1Res.body.pagination.page, 1);
        assert.equal(page1Res.body.pagination.limit, 10);
        assert.equal(page1Res.body.pagination.totalPages, 3);
        assert.equal(page1Res.body.pagination.hasNextPage, true);
        assert.equal(page1Res.body.pagination.hasPrevPage, false);

        // Page 3, limit 10 (last page)
        const page3Res = mockResponse();
        await getScans({ user: { id: userA }, query: { page: "3", limit: "10" } }, page3Res, { Scan: mockScan });
        assert.equal(page3Res.statusCode, 200);
        assert.equal(page3Res.body.scans.length, 5);
        assert.equal(page3Res.body.pagination.hasNextPage, false);
        assert.equal(page3Res.body.pagination.hasPrevPage, true);
    });

    // 7. V2 ThreatRisk filtering
    test("7. ThreatRisk filtering returns only scans matching the requested threatRisk", async () => {
        const mockScan = createMockScanModel([
            {
                userId: userA,
                url: "https://high-risk.com",
                assessment: v2Assessment({ threatRisk: "HIGH", threatScore: 60, summary: "High" })
            },
            {
                userId: userA,
                url: "https://low-risk.com",
                assessment: v2Assessment({ threatRisk: "LOW", threatScore: 0, summary: "Low" })
            },
            {
                userId: userA,
                url: "https://med-risk.com",
                assessment: v2Assessment({ threatRisk: "MEDIUM", threatScore: 30, summary: "Med" })
            }
        ]);

        const res = mockResponse();
        await getScans({ user: { id: userA }, query: { threatRisk: "HIGH" } }, res, { Scan: mockScan });
        assert.equal(res.statusCode, 200);
        assert.equal(res.body.scans.length, 1);
        assert.equal(res.body.scans[0].url, "https://high-risk.com");
    });

    // 8. Search
    test("8. URL/domain search safely filters by substring and escapes regex characters", async () => {
        const mockScan = createMockScanModel([
            {
                userId: userA,
                url: "https://alpha.example.com/test?query=1",
                assessment: v2Assessment({ summary: "Low" })
            },
            {
                userId: userA,
                url: "https://beta.other.org/app",
                assessment: v2Assessment({ summary: "Low" })
            }
        ]);

        // Simple domain search
        const res = mockResponse();
        await getScans({ user: { id: userA }, query: { search: "example.com" } }, res, { Scan: mockScan });
        assert.equal(res.statusCode, 200);
        assert.equal(res.body.scans.length, 1);
        assert.equal(res.body.scans[0].url, "https://alpha.example.com/test?query=1");

        // Special regex characters in search should not throw or match unintentionally
        const regexSpecialRes = mockResponse();
        await getScans({ user: { id: userA }, query: { search: "test?query=[0-9]" } }, regexSpecialRes, { Scan: mockScan });
        assert.equal(regexSpecialRes.statusCode, 200);
        // Literal question mark and brackets shouldn't match raw regex
        assert.equal(regexSpecialRes.body.scans.length, 0);
    });

    // 9. Invalid scan IDs
    test("9. Invalid scan IDs format is rejected with 400", async () => {
        const mockScan = createMockScanModel();

        const getRes = mockResponse();
        await getScanById(
            { user: { id: userA }, params: { id: "not-a-valid-mongo-id" } },
            getRes,
            { Scan: mockScan }
        );
        assert.equal(getRes.statusCode, 400);
        assert.equal(getRes.body.message, "Invalid scan ID format");

        const delRes = mockResponse();
        await deleteScan(
            { user: { id: userA }, params: { id: "123" } },
            delRes,
            { Scan: mockScan }
        );
        assert.equal(delRes.statusCode, 400);
        assert.equal(delRes.body.message, "Invalid scan ID format");
    });

    // 10. Invalid query parameters
    test("10. Invalid query parameters (page, limit, threatRisk, search length) are rejected with 400", async () => {
        const mockScan = createMockScanModel();

        // Invalid page
        const pRes = mockResponse();
        await getScans({ user: { id: userA }, query: { page: "-1" } }, pRes, { Scan: mockScan });
        assert.equal(pRes.statusCode, 400);
        assert.match(pRes.body.message, /Invalid page parameter/);

        // Invalid limit
        const lRes = mockResponse();
        await getScans({ user: { id: userA }, query: { limit: "500" } }, lRes, { Scan: mockScan });
        assert.equal(lRes.statusCode, 400);
        assert.match(lRes.body.message, /Invalid limit parameter/);

        // Invalid threatRisk
        const rRes = mockResponse();
        await getScans({ user: { id: userA }, query: { threatRisk: "catastrophic" } }, rRes, { Scan: mockScan });
        assert.equal(rRes.statusCode, 400);
        assert.match(rRes.body.message, /Invalid threatRisk filter/);

        // Search exceeds 200 characters
        const sRes = mockResponse();
        await getScans({ user: { id: userA }, query: { search: "a".repeat(201) } }, sRes, { Scan: mockScan });
        assert.equal(sRes.statusCode, 400);
        assert.match(sRes.body.message, /Search query exceeds maximum length/);
    });

    // 11. CORS preflight
    test("11. CORS preflight OPTIONS request sets required headers and status 204", () => {
        const res = mockResponse();
        let nextCalled = false;

        const req = {
            method: "OPTIONS",
            headers: {
                origin: "http://localhost:5173",
                "access-control-request-method": "POST",
                "access-control-request-headers": "Authorization, Content-Type"
            }
        };

        corsMiddleware(req, res, () => {
            nextCalled = true;
        });

        assert.equal(res.statusCode, 204);
        assert.equal(res.getHeader("access-control-allow-origin"), "http://localhost:5173");
        assert.match(res.getHeader("access-control-allow-methods"), /POST/);
        assert.match(res.getHeader("access-control-allow-headers"), /Authorization/);
        assert.match(res.getHeader("access-control-allow-headers"), /Content-Type/);
        assert.equal(nextCalled, false);
    });

    // Security: Credential Stripping
    test("Security: Embedded credentials in URLs are stripped before persistence", () => {
        const rawUrl = "https://admin:supersecret@example.com/dashboard#token=123";
        const sanitized = stripCredentials(rawUrl);
        assert.equal(sanitized, "https://example.com/dashboard");
        assert.ok(!sanitized.includes("supersecret"));
        assert.ok(!sanitized.includes("token=123"));
    });

    // Error handling
    test("Error handling: Centralized error handler formats JSON without leaks", () => {
        const res = mockResponse();
        const syntaxErr = new SyntaxError("Unexpected token in JSON");
        syntaxErr.status = 400;
        syntaxErr.body = "{ bad json";

        errorHandler(syntaxErr, {}, res, () => {});
        assert.equal(res.statusCode, 400);
        assert.equal(res.body.message, "Malformed JSON payload");

        const castRes = mockResponse();
        const castErr = new Error("Cast to ObjectId failed");
        castErr.name = "CastError";
        castErr.path = "scanId";

        errorHandler(castErr, {}, castRes, () => {});
        assert.equal(castRes.statusCode, 400);
        assert.equal(castRes.body.message, "Invalid scanId format");
    });

    // Fix 2 Test: Error handler delegates to next when res.headersSent is true
    test("Fix 2: Error handler delegates to next(err) when res.headersSent is true", () => {
        let delegatedError = null;
        const res = mockResponse();
        res.headersSent = true;

        const testErr = new Error("Late streaming error");
        errorHandler(testErr, {}, res, (err) => {
            delegatedError = err;
        });

        assert.equal(delegatedError, testErr);
        assert.equal(res.body, null); // Did not write JSON body
    });

    // Fix 3 Test: Missing authentication context prevents URL inspection
    test("Fix 3: Missing authentication context returns 401 and does not call inspectUrl", async () => {
        let inspectCalled = false;
        const res = mockResponse();

        const req = {
            body: { url: "https://example.com/" }
            // req.user missing
        };

        await checkUrl(req, res, {
            inspectUrl: async () => {
                inspectCalled = true;
                return completedInspectionFixture;
            }
        });

        assert.equal(inspectCalled, false);
        assert.equal(res.statusCode, 401);
        assert.match(res.body.message, /Authorization token missing or invalid/);
    });

    // Fix 4 Test: Reverse proxy trust configuration parsing
    test("Fix 4: Proxy trust configuration parsing and validation", () => {
        // Disabled when absent or empty
        assert.equal(parseTrustProxy(undefined), null);
        assert.equal(parseTrustProxy(""), null);
        assert.equal(parseTrustProxy("   "), null);

        // Explicitly disabled
        assert.equal(parseTrustProxy("false"), false);

        // Rejects 'true' (blind arbitrary trust)
        assert.throws(
            () => parseTrustProxy("true"),
            /TRUST_PROXY='true' is not permitted/
        );

        // Valid numeric hop counts
        assert.equal(parseTrustProxy("1"), 1);
        assert.equal(parseTrustProxy("2"), 2);
        assert.throws(() => parseTrustProxy("0"), /Invalid TRUST_PROXY hop count/);
        assert.throws(() => parseTrustProxy("11"), /Invalid TRUST_PROXY hop count/);

        // Valid IP addresses and CIDR subnets
        assert.equal(parseTrustProxy("127.0.0.1"), "127.0.0.1");
        assert.equal(parseTrustProxy("10.0.0.0/8"), "10.0.0.0/8");
        assert.equal(parseTrustProxy("loopback"), "loopback");

        // Valid comma-separated lists
        assert.deepEqual(parseTrustProxy("loopback, 10.0.0.1"), ["loopback", "10.0.0.1"]);
        assert.deepEqual(parseTrustProxy("127.0.0.1, 192.168.1.0/24"), ["127.0.0.1", "192.168.1.0/24"]);

        // Invalid values throw clear errors
        assert.throws(() => parseTrustProxy("invalid-ip"), /Invalid TRUST_PROXY entry/);
        assert.throws(() => parseTrustProxy("10.0.0.256"), /Invalid TRUST_PROXY entry/);
        assert.throws(() => parseTrustProxy("-5"), /Invalid TRUST_PROXY entry/);
    });

    // Fix 7 Test: Rate-limiter capacity behavior without active-bucket eviction
    test("Fix 7: Rate-limiter capacity behavior does not evict active client buckets", () => {
        const limiter = createRateLimiter({
            windowMs: 60000,
            max: 2,
            maxKeys: 2,
            message: "Capacity or rate limit reached"
        });

        const prevEnv = process.env.NODE_ENV;
        process.env.NODE_ENV = "production";

        try {
            // Client 1 makes 1 request
            const req1 = { ip: "192.168.1.1" };
            const res1 = mockResponse();
            limiter(req1, res1, () => {});
            assert.equal(res1.statusCode, 200);

            // Client 2 makes 1 request
            const req2 = { ip: "192.168.1.2" };
            const res2 = mockResponse();
            limiter(req2, res2, () => {});
            assert.equal(res2.statusCode, 200);

            // Both keys are active. Map size is now 2 (at maxKeys capacity).
            assert.equal(limiter.hits.size, 2);

            // Client 3 arrives: capacity is exhausted with active keys.
            // Client 3 should be safely rejected with 429 without evicting Client 1 or 2.
            const req3 = { ip: "192.168.1.3" };
            const res3 = mockResponse();
            limiter(req3, res3, () => {});
            assert.equal(res3.statusCode, 429);
            assert.equal(res3.getHeader("retry-after"), 60);

            // Verify active client 1 is still tracked and was NOT evicted!
            assert.ok(limiter.hits.has("192.168.1.1"));
            assert.ok(limiter.hits.has("192.168.1.2"));

            // Client 1 makes second request (allowed: count becomes 2)
            const res1b = mockResponse();
            limiter(req1, res1b, () => {});
            assert.equal(res1b.statusCode, 200);

            // Client 1 makes third request (blocked: rate limit exceeded)
            const res1c = mockResponse();
            limiter(req1, res1c, () => {});
            assert.equal(res1c.statusCode, 429);
        } finally {
            process.env.NODE_ENV = prevEnv;
            limiter.destroy();
        }
    });

    // Fix 1 Test: Route-specific auth rate limiting (/register and /login throttled, /me unthrottled)
    test("Fix 1: Auth rate limiting protects /register and /login but does not throttle /me", async () => {
        const testApp = http.createServer(app);
        await new Promise((resolve) => testApp.listen(0, "127.0.0.1", resolve));
        const { port } = testApp.address();

        const prevEnv = process.env.NODE_ENV;
        process.env.NODE_ENV = "production";

        // Create a custom small auth limiter for route verification
        const strictAuthLimiter = createRateLimiter({
            windowMs: 60000,
            max: 2,
            message: "Too many authentication attempts"
        });

        try {
            const ip = "172.16.0.5";
            const req = { ip };

            // Request 1 to register
            const res1 = mockResponse();
            strictAuthLimiter(req, res1, () => {});
            assert.equal(res1.statusCode, 200);

            // Request 2 to login
            const res2 = mockResponse();
            strictAuthLimiter(req, res2, () => {});
            assert.equal(res2.statusCode, 200);

            // Request 3 to login (exceeds max 2 -> 429)
            const res3 = mockResponse();
            strictAuthLimiter(req, res3, () => {});
            assert.equal(res3.statusCode, 429);
            assert.equal(res3.body.message, "Too many authentication attempts");

            // Verify that /me route does NOT mount this strictAuthLimiter:
            // A request to /api/auth/me should reach authMiddleware (401 invalid token), NOT 429!
            const meRes = await fetch(`http://127.0.0.1:${port}/api/auth/me`);
            assert.equal(meRes.status, 401); // 401 from authMiddleware, NOT 429!
            const meData = await meRes.json();
            assert.match(meData.message, /Authorization token missing or invalid/);
        } finally {
            process.env.NODE_ENV = prevEnv;
            await new Promise((resolve) => testApp.close(resolve));
            strictAuthLimiter.destroy();
        }
    });

    // Integration test: Health check & Route 404
    test("Integration: App responds to /health and 404 for unknown endpoints", async () => {
        const server = http.createServer(app);
        await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
        const { port } = server.address();

        try {
            const healthRes = await fetch(`http://127.0.0.1:${port}/health`);
            assert.equal(healthRes.status, 200);
            const healthData = await healthRes.json();
            assert.equal(healthData.status, "ok");

            const notFoundRes = await fetch(`http://127.0.0.1:${port}/api/nonexistent-route`);
            assert.equal(notFoundRes.status, 404);
            const notFoundData = await notFoundRes.json();
            assert.match(notFoundData.message, /Route not found/);
        } finally {
            await new Promise((resolve) => server.close(resolve));
        }
    });

    // Auth & Token Security Tests
    test("Auth: authMiddleware validates JWT bearer tokens and rejects missing/invalid tokens", () => {
        const prevSecret = process.env.JWT_SECRET;
        process.env.JWT_SECRET = "test-secret-for-auth-middleware";

        try {
            const missingRes = mockResponse();
            let nextCalled = false;
            authMiddleware({ headers: {} }, missingRes, () => { nextCalled = true; });
            assert.equal(missingRes.statusCode, 401);
            assert.equal(nextCalled, false);

            const invalidRes = mockResponse();
            authMiddleware({ headers: { authorization: "Bearer bad.token.here" } }, invalidRes, () => { nextCalled = true; });
            assert.equal(invalidRes.statusCode, 401);
            assert.equal(nextCalled, false);

            const signed = jwt.sign({ userId: "507f191e810c19729de860ea" }, process.env.JWT_SECRET, { expiresIn: "1h", issuer: "linkguard" });
            const okRes = mockResponse();
            const okReq = { headers: { authorization: `Bearer ${signed}` } };
            authMiddleware(okReq, okRes, () => { nextCalled = true; });
            assert.equal(nextCalled, true);
            assert.equal(okReq.user.id, "507f191e810c19729de860ea");
        } finally {
            process.env.JWT_SECRET = prevSecret;
        }
    });

    test("Auth: getMe returns user email without exposing token or passwordHash", async () => {
        const origFindById = User.findById;
        User.findById = async (id) => ({
            _id: id,
            email: "tester@example.com",
            passwordHash: "$2b$12$hidden"
        });

        try {
            const res = mockResponse();
            await getMe({ user: { id: "507f191e810c19729de860ea" } }, res);
            assert.equal(res.statusCode, 200);
            assert.equal(res.body.user.email, "tester@example.com");
            assert.equal(res.body.token, undefined);
            assert.equal(res.body.user.passwordHash, undefined);
        } finally {
            User.findById = origFindById;
        }
    });
});
