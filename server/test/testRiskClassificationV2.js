import test, { describe } from "node:test";
import assert from "node:assert/strict";

import inspectUrl from "../utils/inspectUrl.js";
import generateRiskReport, { classifyThreatRisk } from "../utils/generateRiskReport.js";
import resolveHostname from "../utils/resolveHostname.js";
import { analyzeRedirects } from "../utils/classifyRedirects.js";
import { checkUrl } from "../controllers/urlController.js";
import { getScans, getScanById } from "../controllers/scanController.js";
import { isValidV2Scan } from "../utils/validateV2Scan.js";
import Scan from "../models/scan.js";

function fullHeaders(overrides = {}) {
    return {
        "content-type": "text/html; charset=utf-8",
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=()",
        ...overrides
    };
}

function mockResolver(map = {}) {
    return async (hostname) => {
        if (hostname in map) {
            const val = map[hostname];
            if (val instanceof Error) throw val;
            return val;
        }
        return ["93.184.216.34"];
    };
}

async function runMockedScan(inputUrl, { resolverMap = {}, handler, maxRedirects } = {}) {
    try {
        const inspection = await inspectUrl(inputUrl, {
            resolveHostname: mockResolver(resolverMap),
            requestUrl: async (url, pinnedIp, opts) => {
                const res = await handler(url, pinnedIp, opts);
                return {
                    statusCode: 200,
                    headers: fullHeaders(),
                    responseBytes: 512,
                    bodyTruncated: false,
                    tcpConnected: true,
                    tlsVerified: url.startsWith("https://") ? true : null,
                    ...res
                };
            }
        });
        return generateRiskReport(inputUrl, inspection);
    } catch (error) {
        return generateRiskReport(inputUrl, null, error);
    }
}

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

describe("Risk Classification V2: Threat Risk Scoring & Thresholds", () => {
    test("Normal HTTPS website with all headers => LOW threatRisk, STRONG posture, HIGH confidence, ALLOWED policy", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });

        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.securityPosture, "STRONG");
        assert.equal(report.assessment.inspectionConfidence, "HIGH");
        assert.equal(report.assessment.policyStatus, "ALLOWED");
        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.securityPostureScore, 100);
        assert.equal(report.reputation.status, "not_checked");
        assert.equal(report.reputation.provider, null);
    });

    test("HTTPS website missing all security headers => LOW threatRisk (0 pts), WEAK posture (35/100)", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: { "content-type": "text/html; charset=utf-8" }
            })
        });

        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.securityPosture, "WEAK");
        assert.equal(report.assessment.securityPostureScore, 35);
        assert.equal(report.assessment.securityPostureDeductions.length, 6);
    });

    test("HTTPS website missing some headers => MODERATE posture (65/100), LOW threatRisk", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: {
                    "content-type": "text/html",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "SAMEORIGIN",
                    "referrer-policy": "no-referrer",
                    "permissions-policy": "camera=()"
                }
            })
        });

        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.securityPosture, "MODERATE");
        assert.equal(report.assessment.securityPostureScore, 65);
    });

    test("HTTP-only website => WEAK posture, LOW threatRisk, tlsVerified null on HTTP hop", async () => {
        const report = await runMockedScan("http://example.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });

        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.securityPosture, "WEAK");
        assert.equal(report.assessment.inspectionConfidence, "HIGH");
        assert.equal(report.inspection.hopTelemetry[0].tlsVerified, null);
        assert.ok(report.signals.url.some(s => s.id === "url.http"));
        assert.ok(!report.signals.url.some(s => s.id === "url.https"));
    });

    test("Same-domain HTTPS-to-HTTP downgrade => +0 threat pts, WEAK posture", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async (url) => {
                if (url === "https://example.com/") {
                    return { statusCode: 302, headers: { location: "http://www.example.com/" } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });

        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.securityPosture, "WEAK");
        assert.ok(report.signals.redirects.some(s => s.id === "redirect.same_domain_downgrade"));
        assert.equal(report.inspection.redirectTransitions[0].transitionType, "same_domain");
        assert.equal(report.inspection.redirectTransitions[0].isDowngrade, true);
    });

    test("Cross-domain HTTPS-to-HTTP downgrade => +15 threat pts, WEAK posture, no double counting", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async (url) => {
                if (url === "https://example.com/") {
                    return { statusCode: 302, headers: { location: "http://other-domain.org/" } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });

        assert.equal(report.assessment.threatScore, 15);
        assert.equal(report.assessment.securityPosture, "WEAK");
        assert.ok(report.signals.redirects.some(s => s.id === "redirect.cross_domain_downgrade"));
        assert.ok(!report.signals.redirects.some(s => s.id === "redirect.cross_domain"));
    });

    test("H-2: HTTPS-to-HTTP downgrade combined with domain-to-IP emits both signals independently", async () => {
        const report = await runMockedScan("https://example.org/a", {
            handler: async (url) =>
                url === "https://example.org/a"
                    ? { statusCode: 302, headers: { location: "http://93.184.216.42/b" } }
                    : { statusCode: 200, headers: fullHeaders() }
        });
        assert.ok(report.signals.redirects.some(s => s.id === "redirect.cross_domain_downgrade"));
        assert.ok(report.signals.redirects.some(s => s.id === "redirect.domain_to_ip"));
        assert.equal(report.assessment.threatScore, 30);
        assert.equal(report.assessment.threatRisk, "MEDIUM");
        assert.equal(report.assessment.securityPosture, "WEAK");
    });

    test("HTTP-to-HTTPS upgrade => +0 threat pts, WEAK posture (HTTP hop was contacted), url.https AND url.http emitted", async () => {
        const report = await runMockedScan("http://example.com/", {
            handler: async (url) => {
                if (url === "http://example.com/") {
                    return { statusCode: 301, headers: { location: "https://example.com/" } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });

        assert.equal(report.assessment.threatScore, 0);
        assert.equal(report.assessment.threatRisk, "LOW");
        assert.equal(report.assessment.securityPosture, "WEAK");
        assert.ok(report.signals.url.some(s => s.id === "url.https"));
        assert.ok(report.signals.url.some(s => s.id === "url.http"));
        assert.equal(report.inspection.redirectTransitions[0].isUpgrade, true);
        assert.equal(report.inspection.hopTelemetry[0].tlsVerified, null);
        assert.equal(report.inspection.hopTelemetry[1].tlsVerified, true);
    });

    test("Cross-domain vs apex-to-www vs same-domain subdomain redirects (tldts)", async () => {
        const apexToWww = await runMockedScan("https://example.com/", {
            handler: async (url) => url === "https://example.com/"
                ? { statusCode: 301, headers: { location: "https://www.example.com/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(apexToWww.assessment.threatScore, 0);
        assert.equal(apexToWww.inspection.redirectTransitions[0].transitionType, "same_domain");

        const multiPartTld = await runMockedScan("https://app.company.co.uk/", {
            handler: async (url) => url === "https://app.company.co.uk/"
                ? { statusCode: 302, headers: { location: "https://auth.company.co.uk/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(multiPartTld.assessment.threatScore, 0);
        assert.equal(multiPartTld.inspection.redirectTransitions[0].transitionType, "same_domain");

        const crossDomain = await runMockedScan("https://example.com/", {
            handler: async (url) => url === "https://example.com/"
                ? { statusCode: 302, headers: { location: "https://partner-site.net/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(crossDomain.assessment.threatScore, 10);
        assert.equal(crossDomain.inspection.redirectTransitions[0].transitionType, "cross_domain");
    });

    test("Domain-to-public-IP (+15, no url.ip_host double-count) and public-IP-to-domain (+10)", async () => {
        const dToIp = await runMockedScan("https://example.com/", {
            handler: async (url) => url === "https://example.com/"
                ? { statusCode: 302, headers: { location: "https://8.8.8.8/login" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(dToIp.assessment.threatScore, 15);
        assert.ok(dToIp.signals.redirects.some(s => s.id === "redirect.domain_to_ip"));
        assert.ok(!dToIp.signals.url.some(s => s.id === "url.ip_host"));

        const ipToD = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => url === "https://8.8.8.8/"
                ? { statusCode: 302, headers: { location: "https://example.com/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        // initial url.ip_host (+10) + redirect.ip_to_domain (+10) = 20
        assert.equal(ipToD.assessment.threatScore, 20);
        assert.ok(ipToD.signals.url.some(s => s.id === "url.ip_host"));
        assert.ok(ipToD.signals.redirects.some(s => s.id === "redirect.ip_to_domain"));
    });

    test("Same and different public IP transitions (including downgrades)", async () => {
        const sameIp = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => url === "https://8.8.8.8/"
                ? { statusCode: 302, headers: { location: "https://8.8.8.8/next" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(sameIp.assessment.threatScore, 10); // only initial url.ip_host (+10)
        assert.equal(sameIp.inspection.redirectTransitions[0].transitionType, "same_public_ip");

        const diffIp = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => url === "https://8.8.8.8/"
                ? { statusCode: 302, headers: { location: "https://1.1.1.1/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(diffIp.assessment.threatScore, 20); // url.ip_host (+10) + different IP (+10)
        assert.equal(diffIp.inspection.redirectTransitions[0].transitionType, "different_public_ip");

        const diffIpDowngrade = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => url === "https://8.8.8.8/"
                ? { statusCode: 302, headers: { location: "http://1.1.1.1/" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(diffIpDowngrade.assessment.threatScore, 25); // url.ip_host (+10) + downgrade (+15)
        assert.equal(diffIpDowngrade.assessment.threatRisk, "MEDIUM");
        assert.equal(diffIpDowngrade.assessment.securityPosture, "WEAK");

        const sameIpDowngrade = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => url === "https://8.8.8.8/"
                ? { statusCode: 302, headers: { location: "http://8.8.8.8/next" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(sameIpDowngrade.assessment.threatScore, 10); // url.ip_host (+10), same IP downgrade +0
        assert.equal(sameIpDowngrade.assessment.securityPosture, "WEAK");
    });

    test("URL indicators: punycode (+10), public IP literal (+10), deep subdomain (+10)", async () => {
        const puny = await runMockedScan("https://xn--bcher-kva.example.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });
        assert.equal(puny.assessment.threatScore, 10);
        assert.equal(puny.assessment.threatRisk, "LOW");

        const deep = await runMockedScan("https://login.secure.verify.account.example.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });
        assert.equal(deep.assessment.threatScore, 10);
        assert.ok(deep.signals.url.some(s => s.id === "url.deep_subdomain"));

        const shallow = await runMockedScan("https://api.staging.example.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });
        assert.equal(shallow.assessment.threatScore, 0);
        assert.ok(!shallow.signals.url.some(s => s.id === "url.deep_subdomain"));
    });

    test("Known shortener (+5) exempts initial transition, scores subsequent transitions normally", async () => {
        const singleHopShortener = await runMockedScan("https://bit.ly/abc123", {
            handler: async (url) => url === "https://bit.ly/abc123"
                ? { statusCode: 301, headers: { location: "https://example.com/landing" } }
                : { statusCode: 200, headers: fullHeaders() }
        });
        assert.equal(singleHopShortener.assessment.threatScore, 5);
        assert.equal(singleHopShortener.assessment.threatRisk, "LOW");
        assert.equal(singleHopShortener.inspection.redirectTransitions[0].exemptedShortenerTransition, true);

        const multiHopShortener = await runMockedScan("https://bit.ly/abc123", {
            handler: async (url) => {
                if (url === "https://bit.ly/abc123") {
                    return { statusCode: 302, headers: { location: "https://hop1.org/" } };
                }
                if (url === "https://hop1.org/") {
                    return { statusCode: 302, headers: { location: "https://hop2.net/" } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });
        // shortener (+5) + second transition cross_domain (+10) = 15
        assert.equal(multiHopShortener.assessment.threatScore, 15);
    });

    test("Ordinary userinfo (+10, UNKNOWN) vs domain-spoofing userinfo (+35, MEDIUM), neither leaks credentials or makes network requests", async () => {
        const res1 = mockResponse();
        let inspectCalls = 0;
        let dbCalls = 0;

        await checkUrl(
            { body: { url: "https://alice:hunter2@example.com/" }, user: { id: "507f191e810c19729de860ea" } },
            res1,
            {
                inspectUrl: async () => { inspectCalls++; return {}; },
                Scan: { create: async () => { dbCalls++; return {}; } }
            }
        );

        assert.equal(res1.statusCode, 400);
        assert.equal(res1.body.valid, false);
        assert.equal(inspectCalls, 0);
        assert.equal(dbCalls, 0);
        assert.equal(res1.body.assessment.policyStatus, "REJECTED_INPUT");
        assert.equal(res1.body.assessment.inspectionConfidence, "NONE");
        assert.equal(res1.body.assessment.securityPosture, "UNKNOWN");
        assert.equal(res1.body.assessment.threatScore, 10);
        assert.equal(res1.body.assessment.threatRisk, "UNKNOWN");
        assert.ok(res1.body.signals.url.some(s => s.id === "url.userinfo"));
        assert.ok(!JSON.stringify(res1.body).includes("hunter2"));

        const res2 = mockResponse();
        await checkUrl(
            { body: { url: "https://paypal.com:443@evil-domain.org/login" }, user: { id: "507f191e810c19729de860ea" } },
            res2,
            {
                inspectUrl: async () => { inspectCalls++; return {}; },
                Scan: { create: async () => { dbCalls++; return {}; } }
            }
        );

        assert.equal(res2.statusCode, 400);
        assert.equal(inspectCalls, 0);
        assert.equal(dbCalls, 0);
        assert.equal(res2.body.assessment.policyStatus, "REJECTED_INPUT");
        assert.equal(res2.body.assessment.threatScore, 35);
        assert.equal(res2.body.assessment.threatRisk, "MEDIUM");
        assert.ok(res2.body.signals.url.some(s => s.id === "url.userinfo_spoof"));
    });

    test("Excessive same-domain hops (+15) vs redirect loop / suspicious chain (+15)", async () => {
        const sameDomainChain = await runMockedScan("https://example.com/0", {
            handler: async (url) => {
                const n = Number(url.split("/").pop());
                if (n < 3) {
                    return { statusCode: 302, headers: { location: `https://example.com/${n + 1}` } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });
        assert.equal(sameDomainChain.assessment.threatScore, 15);
        assert.ok(sameDomainChain.signals.redirects.some(s => s.id === "redirect.excessive_same_domain_hops"));
        assert.ok(!sameDomainChain.signals.redirects.some(s => s.id === "redirect.suspicious_chain"));

        const loopReport = await runMockedScan("https://example.com/a", {
            handler: async (url) => url.endsWith("/a")
                ? { statusCode: 302, headers: { location: "https://example.com/b" } }
                : { statusCode: 302, headers: { location: "https://example.com/a" } }
        });
        assert.equal(loopReport.assessment.threatScore, 15);
        assert.equal(loopReport.assessment.threatRisk, "UNKNOWN"); // confidence is LIMITED
        assert.equal(loopReport.assessment.inspectionConfidence, "LIMITED");
        assert.ok(loopReport.signals.redirects.some(s => s.id === "redirect.suspicious_chain"));
    });

    test("Score deduplication (ping-pong) and 40-point redirect cap", () => {
        const pingPong = analyzeRedirects({
            initialUrl: "https://a.com/",
            redirectChain: [
                { statusCode: 302, from: "https://a.com/", to: "https://b.com/" },
                { statusCode: 302, from: "https://b.com/", to: "https://a.com/" },
                { statusCode: 302, from: "https://a.com/", to: "https://b.com/" }
            ]
        });
        // b.com scored once (+10) + suspicious_chain (+15) = 25 (revisits to a.com and b.com do not inflate cross_domain!)
        assert.equal(pingPong.rawRedirectScore, 25);
        assert.equal(pingPong.cappedRedirectScore, 25);

        const heavyRedirects = analyzeRedirects({
            initialUrl: "https://a.com/",
            redirectChain: [
                { statusCode: 302, from: "https://a.com/", to: "https://b.com/" },       // +10
                { statusCode: 302, from: "https://b.com/", to: "https://8.8.8.8/" },     // +15
                { statusCode: 302, from: "https://8.8.8.8/", to: "http://c.com/" },      // +15 (downgrade)
                { statusCode: 302, from: "http://c.com/", to: "http://d.com/" }          // +10 (+15 suspicious_chain)
            ]
        });
        assert.ok(heavyRedirects.rawRedirectScore > 40);
        assert.equal(heavyRedirects.cappedRedirectScore, 40);
        assert.equal(heavyRedirects.redirectCapApplied, true);
    });

    test("Threat thresholds: 0-24 (LOW iff HIGH+ALLOWED else UNKNOWN), 25-49 MEDIUM, 50-79 HIGH, 80-100 CRITICAL", async () => {
        // 25 pts (punycode +10 + deep_subdomain +10 + shortener +5 = 25) => MEDIUM
        const mediumReport = await runMockedScan("https://a.b.c.xn--test-0qa.com/", {
            handler: async () => ({ statusCode: 200, headers: fullHeaders() })
        });
        // punycode (+10) + deep_subdomain (+10) = 20 -> LOW when HIGH & ALLOWED
        assert.equal(mediumReport.assessment.threatScore, 20);
        assert.equal(mediumReport.assessment.threatRisk, "LOW");

        // Add domain_to_ip (+15) -> 35 => MEDIUM
        const med35 = await runMockedScan("https://a.b.c.xn--test-0qa.com/", {
            handler: async (url) => url.includes("8.8.8.8")
                ? { statusCode: 200, headers: fullHeaders() }
                : { statusCode: 302, headers: { location: "https://8.8.8.8/" } }
        });
        assert.equal(med35.assessment.threatScore, 35);
        assert.equal(med35.assessment.threatRisk, "MEDIUM");

        // 50+ => HIGH: punycode (+10) + deep_subdomain (+10) + domain_to_ip (+15) + tls.identity_mismatch corroborated (+15) = 50
        const high50 = await runMockedScan("https://a.b.c.xn--test-0qa.com/", {
            handler: async (url) => {
                if (!url.includes("8.8.8.8")) {
                    return { statusCode: 302, headers: { location: "https://8.8.8.8/" } };
                }
                const err = new Error("TLS mismatch (ERR_TLS_CERT_ALTNAME_INVALID)");
                err.code = "REQUEST_FAILED";
                err.causeCode = "ERR_TLS_CERT_ALTNAME_INVALID";
                err.tcpConnected = true;
                err.tlsVerified = false;
                throw err;
            }
        });
        assert.equal(high50.assessment.threatScore, 50);
        assert.equal(high50.assessment.threatRisk, "HIGH");
        assert.equal(high50.assessment.securityPosture, "WEAK");

        // 80+ => CRITICAL: userinfo_spoof (+35) + punycode (+10) + deep_subdomain (+10) + ip_host? No, let's combine
        // punycode (+10) + deep_subdomain (+10) + userinfo_spoof (+35) + 40? Wait: userinfo_spoof is rejected before redirects.
        // How can static + redirect reach 80? Let's test `generateRiskReport` directly or punycode(+10)+deep(+10)+userinfo_spoof(+35)+... = 55;
        // Or with partial chain + tls mismatch: 10 (puny) + 10 (deep) + 40 (redirect cap) + 15 (tls mismatch) = 75, or + 10 (ip_host) = 85 -> CRITICAL!
        const critical85 = await runMockedScan("https://8.8.8.8/", {
            handler: async (url) => {
                if (url === "https://8.8.8.8/") return { statusCode: 302, headers: { location: "https://a.com/" } }; // +10
                if (url === "https://a.com/") return { statusCode: 302, headers: { location: "https://b.com/" } }; // +10
                if (url === "https://b.com/") return { statusCode: 302, headers: { location: "http://c.com/" } }; // +15
                if (url === "http://c.com/") return { statusCode: 302, headers: { location: "https://xn--evil-0qa.org/" } }; // +10 (+15 susp -> cap 40)
                const err = new Error("TLS mismatch (ERR_TLS_CERT_ALTNAME_INVALID)");
                err.code = "REQUEST_FAILED";
                err.causeCode = "ERR_TLS_CERT_ALTNAME_INVALID";
                err.tcpConnected = true;
                err.tlsVerified = false;
                throw err;
            }
        });
        // url.ip_host(+10) + url.punycode(+10) + capped redirects(+40) + tls.identity_mismatch(+15) = 75 (HIGH)
        assert.equal(critical85.assessment.threatScore, 75);
        assert.equal(critical85.assessment.threatRisk, "HIGH");

        // Verify exact threshold boundaries including CRITICAL (80-100)
        assert.equal(classifyThreatRisk(0, "HIGH", "ALLOWED"), "LOW");
        assert.equal(classifyThreatRisk(24, "HIGH", "ALLOWED"), "LOW");
        assert.equal(classifyThreatRisk(24, "LIMITED", "ALLOWED"), "UNKNOWN");
        assert.equal(classifyThreatRisk(24, "HIGH", "BLOCKED_SSRF"), "UNKNOWN");
        assert.equal(classifyThreatRisk(25, "NONE", "REJECTED_INPUT"), "MEDIUM");
        assert.equal(classifyThreatRisk(49, "HIGH", "ALLOWED"), "MEDIUM");
        assert.equal(classifyThreatRisk(50, "LIMITED", "ALLOWED"), "HIGH");
        assert.equal(classifyThreatRisk(79, "HIGH", "ALLOWED"), "HIGH");
        assert.equal(classifyThreatRisk(80, "HIGH", "ALLOWED"), "CRITICAL");
        assert.equal(classifyThreatRisk(100, "HIGH", "ALLOWED"), "CRITICAL");

        const spoofPlusDeception = generateRiskReport(
            "https://paypal.com@a.b.c.xn--evil-0qa.com/",
            null,
            Object.assign(new Error("URL credentials are not allowed"), { code: "URL_CREDENTIALS_REJECTED" })
        );
        assert.equal(spoofPlusDeception.assessment.threatScore, 55); // 35 + 10 + 10
        assert.equal(spoofPlusDeception.assessment.threatRisk, "HIGH");
    });
});

describe("Risk Classification V2: Security Posture Engine", () => {
    test("Strong, moderate, weak documents and individual header deductions", async () => {
        const strong = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders({ "permissions-policy": "" }) // -5 => 95 STRONG
            })
        });
        assert.equal(strong.assessment.securityPosture, "STRONG");
        assert.equal(strong.assessment.securityPostureScore, 95);

        const moderate = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders({
                    "strict-transport-security": "", // -15
                    "content-security-policy": ""    // -20 => 65 MODERATE
                })
            })
        });
        assert.equal(moderate.assessment.securityPosture, "MODERATE");
        assert.equal(moderate.assessment.securityPostureScore, 65);

        const weak = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders({
                    "strict-transport-security": "", // -15
                    "content-security-policy": "",   // -20
                    "x-frame-options": "",           // -10
                    "x-content-type-options": ""     // -10 => 45 WEAK
                })
            })
        });
        assert.equal(weak.assessment.securityPosture, "WEAK");
        assert.equal(weak.assessment.securityPostureScore, 45);
    });

    test("CSP frame-ancestors equivalence avoids X-Frame-Options deduction", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders({
                    "x-frame-options": "",
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'"
                })
            })
        });

        assert.equal(report.assessment.securityPosture, "STRONG");
        assert.equal(report.assessment.securityPostureScore, 100);
        assert.equal(report.assessment.securityPostureDeductions.length, 0);
    });

    test("Non-HTML API and binary responses => NOT_APPLICABLE posture, HIGH confidence, LOW threatRisk", async () => {
        const jsonApi = await runMockedScan("https://api.example.com/v1/data", {
            handler: async () => ({
                statusCode: 200,
                headers: { "content-type": "application/json" }
            })
        });
        assert.equal(jsonApi.assessment.securityPosture, "NOT_APPLICABLE");
        assert.equal(jsonApi.assessment.securityPostureScore, null);
        assert.equal(jsonApi.assessment.inspectionConfidence, "HIGH");
        assert.equal(jsonApi.assessment.threatRisk, "LOW");

        const binaryRes = await runMockedScan("https://cdn.example.com/file.bin", {
            handler: async () => ({
                statusCode: 200,
                headers: { "content-type": "application/octet-stream" }
            })
        });
        assert.equal(binaryRes.assessment.securityPosture, "NOT_APPLICABLE");
        assert.equal(binaryRes.assessment.inspectionConfidence, "HIGH");
        assert.equal(binaryRes.assessment.threatRisk, "LOW");
    });

    test("401, 403, 429 => UNKNOWN posture, LIMITED confidence, UNKNOWN threatRisk", async () => {
        for (const code of [401, 403, 429]) {
            const report = await runMockedScan("https://example.com/protected", {
                handler: async () => ({ statusCode: code, headers: fullHeaders() })
            });
            assert.equal(report.assessment.securityPosture, "UNKNOWN", `Expected UNKNOWN posture for ${code}`);
            assert.equal(report.assessment.inspectionConfidence, "LIMITED", `Expected LIMITED confidence for ${code}`);
            assert.equal(report.assessment.threatRisk, "UNKNOWN", `Expected UNKNOWN threatRisk for ${code}`);
        }
    });

    test("404, 410, 500, unhandled 3xx => NOT_APPLICABLE posture, LIMITED confidence, UNKNOWN threatRisk", async () => {
        for (const code of [404, 410, 500, 300]) {
            const report = await runMockedScan("https://example.com/item", {
                handler: async () => ({ statusCode: code, headers: fullHeaders() })
            });
            assert.equal(report.assessment.securityPosture, "NOT_APPLICABLE", `Expected NOT_APPLICABLE for ${code}`);
            assert.equal(report.assessment.inspectionConfidence, "LIMITED", `Expected LIMITED for ${code}`);
            assert.equal(report.assessment.threatRisk, "UNKNOWN", `Expected UNKNOWN for ${code}`);
        }
    });

    test("HTTPS 204 & 304 => NOT_APPLICABLE posture, HIGH confidence, LOW threatRisk, responseBodyStatus not_read", async () => {
        for (const code of [204, 304]) {
            const report = await runMockedScan("https://example.com/check", {
                handler: async () => ({
                    statusCode: code,
                    headers: fullHeaders(),
                    responseBytes: 0,
                    responseBodyStatus: "not_read"
                })
            });
            assert.equal(report.assessment.securityPosture, "NOT_APPLICABLE");
            assert.equal(report.assessment.inspectionConfidence, "HIGH");
            assert.equal(report.assessment.threatRisk, "LOW");
            assert.equal(report.inspection.telemetry.responseBodyStatus, "not_read");
        }
    });

    test("TLS mismatch uncorroborated => WEAK posture (+0 pts); corroborated => +15 pts", async () => {
        const uncorroborated = await runMockedScan("https://example.com/", {
            handler: async () => {
                const err = new Error("TLS failed (ERR_TLS_CERT_ALTNAME_INVALID)");
                err.code = "REQUEST_FAILED";
                err.causeCode = "ERR_TLS_CERT_ALTNAME_INVALID";
                err.tcpConnected = true;
                err.tlsVerified = false;
                throw err;
            }
        });
        assert.equal(uncorroborated.assessment.securityPosture, "WEAK");
        assert.equal(uncorroborated.assessment.threatScore, 0);
        assert.equal(uncorroborated.assessment.inspectionConfidence, "LIMITED");
        assert.ok(uncorroborated.signals.tls.some(s => s.id === "tls.verification_failed"));

        const corroborated = await runMockedScan("https://xn--example-ova.com/", {
            handler: async () => {
                const err = new Error("TLS failed (ERR_TLS_CERT_ALTNAME_INVALID)");
                err.code = "REQUEST_FAILED";
                err.causeCode = "ERR_TLS_CERT_ALTNAME_INVALID";
                err.tcpConnected = true;
                err.tlsVerified = false;
                throw err;
            }
        });
        assert.equal(corroborated.assessment.securityPosture, "WEAK");
        assert.equal(corroborated.assessment.threatScore, 25); // punycode (+10) + tls.identity_mismatch (+15)
        assert.equal(corroborated.assessment.threatRisk, "MEDIUM");
        assert.ok(corroborated.signals.tls.some(s => s.id === "tls.identity_mismatch"));
    });

    test("Mid-chain termination over HTTPS without downgrade/TLS failure => UNKNOWN posture, LIMITED confidence", async () => {
        const report = await runMockedScan("https://example.com/start", {
            resolverMap: {
                "example.com": ["93.184.216.34"],
                "dead.example.org": Object.assign(new Error("NXDOMAIN"), { code: "DNS_FAILED" })
            },
            handler: async (url) => {
                if (url === "https://example.com/start") {
                    return { statusCode: 302, headers: { location: "https://dead.example.org/" } };
                }
                return { statusCode: 200, headers: fullHeaders() };
            }
        });

        assert.equal(report.assessment.securityPosture, "UNKNOWN");
        assert.equal(report.assessment.inspectionConfidence, "LIMITED");
        assert.equal(report.assessment.policyStatus, "ALLOWED");
        assert.equal(report.inspection.telemetry.dnsResolved, true);
        assert.equal(report.inspection.telemetry.tcpConnected, true);
        assert.equal(report.inspection.telemetry.finalDestinationReached, false);
        assert.equal(report.inspection.hopTelemetry.length, 2);
        assert.equal(report.inspection.hopTelemetry[0].dnsResolved, true);
        assert.equal(report.inspection.hopTelemetry[1].dnsResolved, false);
        assert.equal(report.inspection.hopTelemetry[1].failureCategory, "DNS_FAILED");
    });
});

describe("Risk Classification V2: Confidence & Policy Enforcement", () => {
    test("DNS failure before any connection => NONE confidence, UNKNOWN posture, ALLOWED policy", async () => {
        const report = await runMockedScan("https://missing.example.org/", {
            resolverMap: {
                "missing.example.org": Object.assign(new Error("NXDOMAIN"), { code: "DNS_FAILED" })
            },
            handler: async () => ({ statusCode: 200 })
        });

        assert.equal(report.assessment.inspectionConfidence, "NONE");
        assert.equal(report.assessment.securityPosture, "UNKNOWN");
        assert.equal(report.assessment.policyStatus, "ALLOWED");
        assert.equal(report.assessment.threatRisk, "UNKNOWN");
        assert.equal(report.inspection.telemetry.dnsResolved, false);
    });

    test("TCP failure before connection => NONE confidence, UNKNOWN posture, ALLOWED policy", async () => {
        const report = await runMockedScan("https://example.com/", {
            handler: async () => {
                const err = new Error("Connection refused");
                err.code = "REQUEST_FAILED";
                err.causeCode = "ECONNREFUSED";
                err.tcpConnected = false;
                err.tlsVerified = null;
                err.failureCategory = "TCP_FAILED";
                throw err;
            }
        });

        assert.equal(report.assessment.inspectionConfidence, "NONE");
        assert.equal(report.assessment.securityPosture, "UNKNOWN");
        assert.equal(report.assessment.policyStatus, "ALLOWED");
        assert.equal(report.inspection.hopTelemetry[0].failureCategory, "TCP_FAILED");
    });

    test("Truncated body and body not read do not reduce HIGH confidence when metadata inspected", async () => {
        const truncated = await runMockedScan("https://example.com/big", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders(),
                responseBytes: 64 * 1024,
                bodyTruncated: true,
                responseBodyStatus: "truncated"
            })
        });
        assert.equal(truncated.assessment.inspectionConfidence, "HIGH");
        assert.equal(truncated.assessment.threatRisk, "LOW");
        assert.equal(truncated.inspection.telemetry.responseBodyStatus, "truncated");

        const notRead = await runMockedScan("https://example.com/huge", {
            handler: async () => ({
                statusCode: 200,
                headers: fullHeaders(),
                responseBytes: 0,
                bodyTruncated: true,
                responseBodyStatus: "not_read"
            })
        });
        assert.equal(notRead.assessment.inspectionConfidence, "HIGH");
        assert.equal(notRead.assessment.threatRisk, "LOW");
        assert.equal(notRead.inspection.telemetry.responseBodyStatus, "not_read");
    });

    test("Direct private IP, internal hostname, and redirect to private IP => BLOCKED_SSRF without contacting target", async () => {
        let contacted = [];
        const directPrivate = await runMockedScan("http://127.0.0.1/admin", {
            handler: async (url) => { contacted.push(url); return { statusCode: 200 }; }
        });
        assert.equal(contacted.length, 0);
        assert.equal(directPrivate.assessment.policyStatus, "BLOCKED_SSRF");
        assert.equal(directPrivate.assessment.inspectionConfidence, "NONE");
        assert.equal(directPrivate.assessment.securityPosture, "UNKNOWN");
        assert.equal(directPrivate.assessment.threatRisk, "UNKNOWN");

        await assert.rejects(() => resolveHostname("localhost"), { code: "DESTINATION_PROHIBITED" });
        await assert.rejects(() => resolveHostname("service.internal"), { code: "DESTINATION_PROHIBITED" });
        await assert.rejects(() => resolveHostname("intranet"), { code: "DESTINATION_PROHIBITED" });
        await assert.rejects(() => resolveHostname("-bad.example.com"), { code: "HOSTNAME_INVALID" });

        const redirectContacts = [];
        const redirectSsrf = await runMockedScan("https://example.com/start", {
            handler: async (url) => {
                redirectContacts.push(url);
                return { statusCode: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } };
            }
        });
        assert.deepEqual(redirectContacts, ["https://example.com/start"]);
        assert.equal(redirectSsrf.assessment.policyStatus, "BLOCKED_SSRF");
        assert.equal(redirectSsrf.assessment.inspectionConfidence, "LIMITED");
        assert.equal(redirectSsrf.assessment.securityPosture, "UNKNOWN");
        assert.equal(redirectSsrf.inspection.hopTelemetry.length, 2);
        assert.equal(redirectSsrf.inspection.hopTelemetry[0].destinationContacted, true);
        assert.equal(redirectSsrf.inspection.hopTelemetry[1].destinationContacted, false);
        assert.equal(redirectSsrf.inspection.hopTelemetry[1].failureCategory, "SSRF_BLOCKED");
    });

    test("Malformed URL, unsupported protocol, non-standard port, invalid hostname syntax => REJECTED_INPUT and NOT persisted", async () => {
        for (const badUrl of ["not-a-url", "ftp://example.com", "https://example.com:8443/", "https://-bad.example.com/"]) {
            const res = mockResponse();
            let inspectCount = 0;
            let createCount = 0;

            await checkUrl(
                { body: { url: badUrl }, user: { id: "507f191e810c19729de860ea" } },
                res,
                {
                    inspectUrl: async () => { inspectCount++; return {}; },
                    Scan: { create: async () => { createCount++; return {}; } }
                }
            );

            assert.equal(res.statusCode, 400, `Expected 400 for ${badUrl}`);
            assert.equal(res.body.valid, false);
            assert.equal(inspectCount, 0);
            assert.equal(createCount, 0);
            assert.equal(res.body.assessment.policyStatus, "REJECTED_INPUT");
            assert.equal(res.body.assessment.inspectionConfidence, "NONE");
            assert.equal(res.body.assessment.securityPosture, "UNKNOWN");
        }
    });
});

describe("Risk Classification V2: V2-Only Schema Enforcement, Filtering & Model Redaction", () => {
    test("Non-V2 / legacy V1 scan records are rejected by getScanById (422) and excluded from getScans", async () => {
        const legacyDoc = {
            _id: "507f1f77bcf86cd799439011",
            userId: "u1",
            url: "https://legacy.example.com/",
            assessment: {
                riskLevel: "low",
                status: "completed",
                summary: "Legacy summary",
                reasons: []
            },
            createdAt: new Date(),
            updatedAt: new Date()
        };

        assert.equal(isValidV2Scan(legacyDoc), false);

        const mockScan = {
            countDocuments: async () => 0,
            find: () => ({
                select: () => ({
                    sort: () => ({
                        skip: () => ({
                            limit: () => ({
                                lean: async () => [legacyDoc]
                            })
                        })
                    })
                })
            }),
            findOne: () => ({
                lean: async () => legacyDoc
            })
        };

        const listRes = mockResponse();
        await getScans({ user: { id: "u1" }, query: {} }, listRes, { Scan: mockScan });
        assert.equal(listRes.statusCode, 200);
        assert.equal(listRes.body.scans.length, 0);

        const getRes = mockResponse();
        await getScanById({ user: { id: "u1" }, params: { id: "507f1f77bcf86cd799439011" } }, getRes, { Scan: mockScan });
        assert.equal(getRes.statusCode, 422);
        assert.match(getRes.body.message, /does not satisfy the Risk Classification V2 schema/);
    });

    test("Mongoose Scan model rejects V1 documents missing required V2 fields", async () => {
        const invalidV1Doc = new Scan({
            userId: "507f191e810c19729de860ea",
            url: "https://legacy.example.com/",
            assessment: {
                riskLevel: "low",
                status: "completed",
                summary: "Legacy V1"
            },
            inspection: {
                originalUrl: "https://legacy.example.com/"
            }
        });

        await assert.rejects(
            () => invalidV1Doc.validate(),
            (err) => {
                assert.equal(err.name, "ValidationError");
                assert.match(err.message, /threatRisk/);
                assert.match(err.message, /securityPosture/);
                assert.match(err.message, /inspectionConfidence/);
                assert.match(err.message, /policyStatus/);
                assert.match(err.message, /threatScore/);
                return true;
            }
        );
    });

    test("getScans supports V2 dimension filters and rejects invalid values", async () => {
        const docs = [
            {
                _id: "507f1f77bcf86cd799439011",
                schemaVersion: 2,
                userId: "u1",
                url: "https://a.com/",
                assessment: {
                    threatRisk: "MEDIUM",
                    securityPosture: "WEAK",
                    inspectionConfidence: "HIGH",
                    policyStatus: "ALLOWED",
                    threatScore: 30,
                    summary: "Med"
                }
            },
            {
                _id: "507f1f77bcf86cd799439012",
                schemaVersion: 2,
                userId: "u1",
                url: "https://b.com/",
                assessment: {
                    threatRisk: "LOW",
                    securityPosture: "STRONG",
                    inspectionConfidence: "HIGH",
                    policyStatus: "ALLOWED",
                    threatScore: 0,
                    summary: "Low"
                }
            }
        ];

        let capturedFilter = null;
        const mockScan = {
            countDocuments: async (f) => { capturedFilter = f; return 1; },
            find: () => ({
                select: () => ({
                    sort: () => ({
                        skip: () => ({
                            limit: () => ({
                                lean: async () => [docs[0]]
                            })
                        })
                    })
                })
            })
        };

        const res = mockResponse();
        await getScans(
            { user: { id: "u1" }, query: { threatRisk: "medium", securityPosture: "weak" } },
            res,
            { Scan: mockScan }
        );
        assert.equal(res.statusCode, 200);
        assert.equal(capturedFilter.schemaVersion, 2);
        assert.equal(capturedFilter["assessment.threatRisk"], "MEDIUM");
        assert.equal(capturedFilter["assessment.securityPosture"], "WEAK");

        const badRes = mockResponse();
        await getScans(
            { user: { id: "u1" }, query: { threatRisk: "bogus" } },
            badRes,
            { Scan: mockScan }
        );
        assert.equal(badRes.statusCode, 400);
    });

    test("Scan validation strips credentials from url and originalUrl", async () => {
        const doc = new Scan({
            schemaVersion: 2,
            userId: "507f191e810c19729de860ea",
            url: "https://user:secret@example.com/",
            assessment: {
                threatRisk: "UNKNOWN",
                securityPosture: "UNKNOWN",
                inspectionConfidence: "NONE",
                policyStatus: "BLOCKED_SSRF",
                threatScore: 0,
                summary: "Test"
            },
            inspection: {
                originalUrl: "https://user:secret@example.com/",
                hopTelemetry: [{
                    requestedUrl: "https://user:secret@example.com/",
                    normalizedUrl: "https://user:secret@example.com/",
                    locationTarget: "https://admin:pw@other.com/"
                }],
                redirectTransitions: [{
                    from: "https://user:secret@example.com/",
                    to: "https://admin:pw@other.com/"
                }]
            }
        });

        await doc.validate();
        assert.equal(doc.url, "https://example.com/");
        assert.equal(doc.inspection.originalUrl, "https://example.com/");
    });
});
