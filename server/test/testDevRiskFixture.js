import test, { describe } from "node:test";
import assert from "node:assert/strict";

import {
    DEV_HIGH_RISK_FIXTURE_URL,
    isDevFixtureEnabled,
    isDevFixtureUrl,
    runDevHighRiskFixture
} from "../utils/devRiskFixture.js";
import { checkUrl } from "../controllers/urlController.js";
import { getScanById } from "../controllers/scanController.js";

function mockResponse() {
    return {
        statusCode: 200,
        body: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(val) {
            this.body = val;
            return this;
        }
    };
}

describe("Development-Only HIGH-RISK Integration Fixture", () => {
    test("Fixture runs end-to-end through controller, persistence, and report retrieval with exact score 55 and HIGH threatRisk", async () => {
        const prevNodeEnv = process.env.NODE_ENV;
        const prevFlag = process.env.ENABLE_DEV_RISK_FIXTURE;
        const originalFetch = globalThis.fetch;

        process.env.NODE_ENV = "development";
        process.env.ENABLE_DEV_RISK_FIXTURE = "true";
        globalThis.fetch = async () => {
            throw new Error("External network fetch must not be called by dev fixture");
        };

        const store = [];
        const mockScanModel = {
            async create(doc) {
                const saved = {
                    _id: "507f1f77bcf86cd799439055",
                    createdAt: new Date(),
                    updatedAt: new Date(),
                    ...doc
                };
                store.push(saved);
                return saved;
            },
            findOne(filter) {
                const found = store.find(
                    d => d._id === filter._id && d.userId === filter.userId
                );
                return {
                    lean: async () => found || null
                };
            }
        };

        try {
            const req = {
                body: { url: DEV_HIGH_RISK_FIXTURE_URL },
                user: { id: "507f191e810c19729de860ea" }
            };
            const res = mockResponse();

            await checkUrl(req, res, { Scan: mockScanModel });

            assert.equal(res.statusCode, 200);
            assert.equal(res.body.id, "507f1f77bcf86cd799439055");
            assert.equal(res.body.assessment.threatScore, 55);
            assert.equal(res.body.assessment.threatRisk, "HIGH");
            assert.equal(res.body.assessment.securityPosture, "STRONG");
            assert.equal(res.body.assessment.securityPostureScore, 100);
            assert.equal(res.body.assessment.inspectionConfidence, "HIGH");
            assert.equal(res.body.assessment.policyStatus, "ALLOWED");

            const breakdown = Object.fromEntries(
                res.body.assessment.threatScoreBreakdown.map(b => [b.signalId, b.points])
            );
            assert.deepEqual(breakdown, {
                "url.userinfo": 10,
                "url.punycode": 10,
                "url.deep_subdomain": 10,
                "redirect.cross_domain": 10,
                "redirect.domain_to_ip": 15
            });

            // Redirect chain & hop telemetry populated
            assert.equal(res.body.inspection.redirectCount, 2);
            assert.equal(res.body.inspection.hopTelemetry.length, 3);
            assert.equal(res.body.inspection.redirectTransitions.length, 2);
            assert.equal(res.body.inspection.redirectTransitions[0].transitionType, "cross_domain");
            assert.equal(res.body.inspection.redirectTransitions[1].transitionType, "domain_to_ip");

            // No credential leakage in HTTP response or persisted DB record
            const responseText = JSON.stringify(res.body);
            const persistedText = JSON.stringify(store[0]);
            assert.ok(!responseText.includes("fixture-pass"));
            assert.ok(!responseText.includes("demo-user"));
            assert.ok(!persistedText.includes("fixture-pass"));
            assert.ok(!persistedText.includes("demo-user"));

            // Verify retrieval via getScanById
            const getRes = mockResponse();
            await getScanById(
                { user: { id: "507f191e810c19729de860ea" }, params: { id: res.body.id } },
                getRes,
                { Scan: mockScanModel }
            );
            assert.equal(getRes.statusCode, 200);
            assert.equal(getRes.body.assessment.threatRisk, "HIGH");
            assert.equal(getRes.body.assessment.threatScore, 55);
        } finally {
            globalThis.fetch = originalFetch;
            process.env.NODE_ENV = prevNodeEnv;
            process.env.ENABLE_DEV_RISK_FIXTURE = prevFlag;
        }
    });

    test("Fixture is strictly unavailable in production and when disabled", async () => {
        const prevNodeEnv = process.env.NODE_ENV;
        const prevFlag = process.env.ENABLE_DEV_RISK_FIXTURE;

        try {
            process.env.NODE_ENV = "production";
            process.env.ENABLE_DEV_RISK_FIXTURE = "true";
            assert.equal(isDevFixtureEnabled(), false);

            await assert.rejects(
                () => runDevHighRiskFixture(DEV_HIGH_RISK_FIXTURE_URL),
                { code: "FIXTURE_DISABLED" }
            );

            // In production, checkUrl rejects the fixture URL as REJECTED_INPUT (embedded credentials)
            const prodRes = mockResponse();
            let dbWrites = 0;
            await checkUrl(
                { body: { url: DEV_HIGH_RISK_FIXTURE_URL }, user: { id: "507f191e810c19729de860ea" } },
                prodRes,
                { Scan: { create: async () => { dbWrites++; return {}; } } }
            );
            assert.equal(prodRes.statusCode, 400);
            assert.equal(prodRes.body.assessment.policyStatus, "REJECTED_INPUT");
            assert.equal(dbWrites, 0);

            // Also disabled in development when ENABLE_DEV_RISK_FIXTURE is not "true"
            process.env.NODE_ENV = "development";
            process.env.ENABLE_DEV_RISK_FIXTURE = "false";
            assert.equal(isDevFixtureEnabled(), false);
        } finally {
            process.env.NODE_ENV = prevNodeEnv;
            process.env.ENABLE_DEV_RISK_FIXTURE = prevFlag;
        }
    });

    test("Fixture does not bypass SSRF, auth, or userinfo rejection for any other URL", async () => {
        const prevNodeEnv = process.env.NODE_ENV;
        const prevFlag = process.env.ENABLE_DEV_RISK_FIXTURE;

        process.env.NODE_ENV = "development";
        process.env.ENABLE_DEV_RISK_FIXTURE = "true";

        try {
            // Unauthenticated request to fixture URL still gets 401
            const unauthRes = mockResponse();
            await checkUrl({ body: { url: DEV_HIGH_RISK_FIXTURE_URL } }, unauthRes);
            assert.equal(unauthRes.statusCode, 401);

            // Arbitrary local URL (standard port) still blocked as SSRF
            let inspectCalled = false;
            const localRes = mockResponse();
            await checkUrl(
                { body: { url: "http://127.0.0.1/dev-fixture/start" }, user: { id: "507f191e810c19729de860ea" } },
                localRes,
                { Scan: { create: async (doc) => ({ _id: "507f1f77bcf86cd799439099", ...doc }) } }
            );
            assert.equal(localRes.statusCode, 200);
            assert.equal(localRes.body.assessment.policyStatus, "BLOCKED_SSRF");

            // Arbitrary local URL with non-standard port is rejected before inspection
            const localPortRes = mockResponse();
            await checkUrl(
                { body: { url: "http://127.0.0.1:5000/dev-fixture/start" }, user: { id: "507f191e810c19729de860ea" } },
                localPortRes,
                {
                    inspectUrl: async () => { inspectCalled = true; return {}; },
                    Scan: { create: async () => ({}) }
                }
            );
            assert.equal(localPortRes.statusCode, 400);
            assert.equal(localPortRes.body.assessment.policyStatus, "REJECTED_INPUT");
            assert.equal(inspectCalled, false);

            // Any other userinfo URL still rejected before inspection
            const otherUserinfoRes = mockResponse();
            await checkUrl(
                { body: { url: "https://alice:pw@sub1.sub2.sub3.xn--lg-fixture-0qa.example.com/other" }, user: { id: "507f191e810c19729de860ea" } },
                otherUserinfoRes,
                {
                    inspectUrl: async () => { inspectCalled = true; return {}; },
                    Scan: { create: async () => ({}) }
                }
            );
            assert.equal(otherUserinfoRes.statusCode, 400);
            assert.equal(otherUserinfoRes.body.assessment.policyStatus, "REJECTED_INPUT");
            assert.equal(inspectCalled, false);
            assert.equal(isDevFixtureUrl("https://alice:pw@sub1.sub2.sub3.xn--lg-fixture-0qa.example.com/other"), false);
        } finally {
            process.env.NODE_ENV = prevNodeEnv;
            process.env.ENABLE_DEV_RISK_FIXTURE = prevFlag;
        }
    });
});
