import test from "node:test";
import assert from "node:assert/strict";

import inspectUrl from "../utils/inspectUrl.js";
import generateRiskReport from "../utils/generateRiskReport.js";
import { safeUrl } from "../utils/analyzeUrl.js";
import { analyzeRedirects } from "../utils/classifyRedirects.js";

test("Deterministic Risk V2 integration: punycode deep subdomain + ordinary userinfo + cross-domain + domain-to-IP", async () => {
    const inputUrl = "https://alice:secret-pass@sub1.sub2.sub3.xn--example-ova.com/landing";
    const sanitizedInitialUrl = safeUrl(inputUrl);
    assert.equal(sanitizedInitialUrl, "https://sub1.sub2.sub3.xn--example-ova.com/landing");

    // Guard against any accidental real network call via fetch (e.g. DoH)
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => {
        throw new Error("Real network fetch is forbidden in deterministic integration test");
    };

    const dnsCalls = [];
    const httpCalls = [];

    const mockedResolveHostname = async (hostname) => {
        dnsCalls.push(hostname);
        if (hostname === "sub1.sub2.sub3.xn--example-ova.com") {
            return ["93.184.216.34"];
        }
        if (hostname === "redirect-target.org") {
            return ["8.8.4.4"];
        }
        if (hostname === "1.1.1.1") {
            return ["1.1.1.1"];
        }
        throw new Error(`Unexpected hostname resolution: ${hostname}`);
    };

    const mockedRequestUrl = async (url, pinnedIp) => {
        httpCalls.push({ url, pinnedIp });
        assert.ok(!url.includes("alice") && !url.includes("secret-pass"), "Credentials must never be transmitted");

        if (url === "https://sub1.sub2.sub3.xn--example-ova.com/landing") {
            assert.equal(pinnedIp, "93.184.216.34");
            return {
                statusCode: 302,
                headers: { location: "https://redirect-target.org/step" },
                responseBytes: 0,
                bodyTruncated: false,
                tcpConnected: true,
                tlsVerified: true
            };
        }

        if (url === "https://redirect-target.org/step") {
            assert.equal(pinnedIp, "8.8.4.4");
            return {
                statusCode: 302,
                headers: { location: "https://1.1.1.1/final" },
                responseBytes: 0,
                bodyTruncated: false,
                tcpConnected: true,
                tlsVerified: true
            };
        }

        if (url === "https://1.1.1.1/final") {
            assert.equal(pinnedIp, "1.1.1.1");
            return {
                statusCode: 200,
                headers: {
                    "content-type": "text/html; charset=utf-8",
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "DENY",
                    "referrer-policy": "strict-origin-when-cross-origin",
                    "permissions-policy": "geolocation=()"
                },
                responseBytes: 1024,
                bodyTruncated: false,
                tcpConnected: true,
                tlsVerified: true
            };
        }

        throw new Error(`Unexpected request URL: ${url}`);
    };

    let inspection;
    try {
        // Inspect the sanitized URL with mocked DNS and transport
        inspection = await inspectUrl(sanitizedInitialUrl, {
            resolveHostname: mockedResolveHostname,
            requestUrl: mockedRequestUrl
        });
    } finally {
        globalThis.fetch = originalFetch;
    }

    const report = generateRiskReport(inputUrl, inspection);

    // 1. Mocked destinations only; expected hop sequence traversed
    assert.deepEqual(dnsCalls, [
        "sub1.sub2.sub3.xn--example-ova.com",
        "redirect-target.org",
        "1.1.1.1"
    ]);
    assert.equal(httpCalls.length, 3);

    // 2. Credentials never leak into the generated report
    const serialized = JSON.stringify(report);
    assert.ok(!serialized.includes("secret-pass"));
    assert.ok(!serialized.includes("alice:"));

    // 3. Expected four classification dimensions & score
    assert.equal(report.assessment.threatScore, 55);
    assert.equal(report.assessment.threatRisk, "HIGH");
    assert.equal(report.assessment.policyStatus, "ALLOWED");
    assert.equal(report.assessment.inspectionConfidence, "HIGH");
    assert.equal(report.assessment.securityPosture, "STRONG");
    assert.equal(report.assessment.securityPostureScore, 100);
    assert.equal(report.reputation.status, "not_checked");

    // 4. Exact signal contributions and zero double-counting
    const breakdownMap = Object.fromEntries(
        report.assessment.threatScoreBreakdown.map(item => [item.signalId, item.points])
    );
    assert.deepEqual(breakdownMap, {
        "url.userinfo": 10,
        "url.punycode": 10,
        "url.deep_subdomain": 10,
        "redirect.cross_domain": 10,
        "redirect.domain_to_ip": 15
    });
    assert.equal(report.assessment.threatScoreBreakdown.length, 5);

    const allSignals = [
        ...report.signals.url,
        ...report.signals.redirects,
        ...report.signals.tls,
        ...report.signals.http
    ];
    assert.ok(!allSignals.some(s => s.id === "url.ip_host"), "url.ip_host must not double-count redirect.domain_to_ip");
    assert.ok(!allSignals.some(s => s.id === "url.userinfo_spoof"));
    assert.ok(!allSignals.some(s => s.id === "redirect.suspicious_chain"));
    assert.ok(!allSignals.some(s => s.id === "redirect.excessive_same_domain_hops"));

    // 5. Redirect cap respected
    assert.equal(report.assessment.redirectScoreRaw, 25);
    assert.equal(report.assessment.redirectScoreCapped, 25);
    assert.equal(report.assessment.redirectCapApplied, false);

    // Verify cap enforcement when raw redirect score exceeds 40
    const overCapRedirects = analyzeRedirects({
        initialUrl: "https://sub1.sub2.sub3.xn--example-ova.com/landing",
        redirectChain: [
            { statusCode: 302, from: "https://sub1.sub2.sub3.xn--example-ova.com/landing", to: "https://redirect-target.org/step" },
            { statusCode: 302, from: "https://redirect-target.org/step", to: "https://1.1.1.1/final" },
            { statusCode: 302, from: "https://1.1.1.1/final", to: "http://another-domain.net/downgrade" },
            { statusCode: 302, from: "http://another-domain.net/downgrade", to: "http://fourth-domain.org/end" }
        ]
    });
    assert.ok(overCapRedirects.rawRedirectScore > 40);
    assert.equal(overCapRedirects.cappedRedirectScore, 40);
    assert.equal(overCapRedirects.redirectCapApplied, true);

    // 6. Per-hop & aggregate telemetry verification
    assert.equal(report.inspection.redirectCount, 2);
    assert.equal(report.inspection.hopTelemetry.length, 3);
    assert.equal(report.inspection.redirectTransitions[0].transitionType, "cross_domain");
    assert.equal(report.inspection.redirectTransitions[1].transitionType, "domain_to_ip");
    assert.deepEqual(report.inspection.telemetry, {
        dnsResolved: true,
        tcpConnected: true,
        tlsVerified: true,
        httpResponseReceived: true,
        finalDestinationReached: true,
        responseMetadataInspected: true,
        responseBodyStatus: "full"
    });
});
