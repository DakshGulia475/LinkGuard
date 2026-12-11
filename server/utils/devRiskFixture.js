import http from "node:http";
import net from "node:net";
import validateHostname from "./validateHostname.js";
import isPublicIp from "./isPublicIp.js";
import inspectUrl from "./inspectUrl.js";
import generateRiskReport from "./generateRiskReport.js";
import { safeUrl } from "./analyzeUrl.js";

const DEV_HIGH_RISK_FIXTURE_URL =
    "https://demo-user:fixture-pass@sub1.sub2.sub3.xn--lg-fixture-0qa.example.com/dev-fixture/start";

const FIXTURE_HOST_INITIAL = "sub1.sub2.sub3.xn--lg-fixture-0qa.example.com";
const FIXTURE_HOST_HOP_1 = "fixture-hop.example.org";
const FIXTURE_PUBLIC_IP = "93.184.216.34";

const ALLOWED_FIXTURE_TARGETS = new Map([
    [
        `https://${FIXTURE_HOST_INITIAL}/dev-fixture/start`,
        { expectedIp: FIXTURE_PUBLIC_IP, path: "/dev-fixture/start", host: FIXTURE_HOST_INITIAL }
    ],
    [
        `https://${FIXTURE_HOST_HOP_1}/step`,
        { expectedIp: FIXTURE_PUBLIC_IP, path: "/step", host: FIXTURE_HOST_HOP_1 }
    ],
    [
        `https://${FIXTURE_PUBLIC_IP}/dev-fixture/final`,
        { expectedIp: FIXTURE_PUBLIC_IP, path: "/dev-fixture/final", host: FIXTURE_PUBLIC_IP }
    ]
]);

export function isDevFixtureEnabled() {
    return (
        process.env.NODE_ENV !== "production" &&
        process.env.ENABLE_DEV_RISK_FIXTURE === "true"
    );
}

export function isDevFixtureUrl(rawUrl) {
    return (
        typeof rawUrl === "string" &&
        rawUrl.trim() === DEV_HIGH_RISK_FIXTURE_URL
    );
}

function createFixtureServer() {
    return http.createServer((req, res) => {
        if (req.url === "/dev-fixture/start") {
            res.writeHead(302, {
                Location: `https://${FIXTURE_HOST_HOP_1}/step`,
                "Content-Type": "text/plain; charset=utf-8"
            });
            res.end("Redirecting to second fixture domain");
            return;
        }

        if (req.url === "/step") {
            res.writeHead(302, {
                Location: `https://${FIXTURE_PUBLIC_IP}/dev-fixture/final`,
                "Content-Type": "text/plain; charset=utf-8"
            });
            res.end("Redirecting to fixture public IP");
            return;
        }

        if (req.url === "/dev-fixture/final") {
            res.writeHead(200, {
                "Content-Type": "text/html; charset=utf-8",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=()"
            });
            res.end("<!doctype html><html><body><h1>LinkGuard Dev Risk Fixture</h1></body></html>");
            return;
        }

        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not found");
    });
}

const MAX_RESPONSE_BYTES = 64 * 1024;

function requestLocalFixture(port, targetUrl, pinnedIp, { timeoutMs = 5000 } = {}) {
    return new Promise((resolve, reject) => {
        const spec = ALLOWED_FIXTURE_TARGETS.get(targetUrl);
        if (!spec) {
            reject(Object.assign(new Error("Target is not an allowlisted dev fixture URL"), {
                code: "DESTINATION_PROHIBITED"
            }));
            return;
        }

        if (!isPublicIp(pinnedIp) || pinnedIp !== spec.expectedIp) {
            reject(Object.assign(new Error("Pinned IP failed dev fixture validation"), {
                code: "DESTINATION_PROHIBITED"
            }));
            return;
        }

        const parsed = new URL(targetUrl);
        if (parsed.username || parsed.password) {
            reject(Object.assign(new Error("Credentials must be stripped before outbound request"), {
                code: "URL_INVALID"
            }));
            return;
        }

        const req = http.request(
            {
                hostname: "127.0.0.1",
                port,
                path: spec.path,
                method: "GET",
                timeout: timeoutMs,
                headers: {
                    Host: spec.host,
                    "User-Agent": "LinkGuard-DevFixture/1.0"
                }
            },
            (res) => {
                let responseBytes = 0;
                let bodyTruncated = false;

                res.on("data", (chunk) => {
                    if (responseBytes + chunk.length > MAX_RESPONSE_BYTES) {
                        responseBytes = MAX_RESPONSE_BYTES;
                        bodyTruncated = true;
                        res.destroy();
                        req.destroy();
                        resolve({
                            statusCode: res.statusCode,
                            headers: res.headers,
                            responseBytes,
                            bodyTruncated: true,
                            responseBodyStatus: "truncated",
                            tcpConnected: true,
                            tlsVerified: true
                        });
                        return;
                    }
                    responseBytes += chunk.length;
                });

                res.on("end", () => {
                    if (bodyTruncated) return;
                    resolve({
                        statusCode: res.statusCode,
                        headers: res.headers,
                        responseBytes,
                        bodyTruncated: false,
                        responseBodyStatus: "full",
                        tcpConnected: true,
                        tlsVerified: true
                    });
                });

                res.on("error", (err) => reject(err));
            }
        );

        req.on("timeout", () => {
            req.destroy();
            reject(Object.assign(new Error("Fixture request timed out"), { code: "REQUEST_TIMEOUT" }));
        });

        req.on("error", (err) => reject(err));
        req.end();
    });
}

/**
 * Executes the exact development-only HIGH-RISK redirect fixture through the real
 * inspectUrl + generateRiskReport pipeline using an ephemeral loopback-only server.
 * Strictly disabled in production and restricted to DEV_HIGH_RISK_FIXTURE_URL.
 */
export async function runDevHighRiskFixture(rawUrl) {
    if (!isDevFixtureEnabled()) {
        throw Object.assign(new Error("Development risk fixture is disabled"), {
            code: "FIXTURE_DISABLED"
        });
    }

    if (!isDevFixtureUrl(rawUrl)) {
        throw Object.assign(new Error("URL does not match the development risk fixture"), {
            code: "URL_INVALID"
        });
    }

    const sanitizedInitialUrl = safeUrl(rawUrl);
    if (!sanitizedInitialUrl) {
        throw Object.assign(new Error("Invalid fixture URL"), { code: "URL_INVALID" });
    }

    const server = createFixtureServer();
    await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", resolve);
    });

    const { port } = server.address();

    try {
        const fixtureResolveHostname = async (hostname) => {
            if (net.isIP(hostname) !== 0) {
                if (!isPublicIp(hostname) || hostname !== FIXTURE_PUBLIC_IP) {
                    throw Object.assign(new Error("Prohibited IP"), { code: "DESTINATION_PROHIBITED" });
                }
                return [hostname];
            }

            if (!validateHostname(hostname)) {
                throw Object.assign(new Error("Invalid hostname"), { code: "HOSTNAME_INVALID" });
            }

            if (hostname === FIXTURE_HOST_INITIAL || hostname === FIXTURE_HOST_HOP_1) {
                return [FIXTURE_PUBLIC_IP];
            }

            throw Object.assign(new Error("Unexpected hostname for dev fixture"), {
                code: "DESTINATION_PROHIBITED"
            });
        };

        const inspection = await inspectUrl(sanitizedInitialUrl, {
            resolveHostname: fixtureResolveHostname,
            requestUrl: (targetUrl, pinnedIp, opts) =>
                requestLocalFixture(port, targetUrl, pinnedIp, opts)
        });

        const report = generateRiskReport(rawUrl, inspection);
        report.limitations = [
            "Development-only local redirect fixture executed on 127.0.0.1; no external network calls were made.",
            ...report.limitations
        ];
        return report;
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
}

export { DEV_HIGH_RISK_FIXTURE_URL };
