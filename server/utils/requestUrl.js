import http from "node:http";
import https from "node:https";
import net from "node:net";
import ipaddr from "ipaddr.js";
import isPublicIp from "./isPublicIp.js";

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 64 * 1024;

function makeError(message, code, causeCode = null, meta = {}) {
    const error = new Error(message);
    error.code = code;
    if (causeCode) {
        error.causeCode = causeCode;
    }
    Object.assign(error, meta);
    return error;
}

const TLS_ERROR_CODES = new Set([
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "SELF_SIGNED_CERT_IN_CHAIN",
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "CERT_HAS_EXPIRED",
    "CERT_NOT_YET_VALID",
    "ERR_TLS_CERT_ALTNAME_INVALID",
    "TLS_ERROR"
]);

const TCP_ERROR_CODES = new Set([
    "ECONNREFUSED",
    "ECONNRESET",
    "EHOSTUNREACH",
    "ENETUNREACH",
    "EPIPE",
    "ENOTFOUND",
    "ECONNABORTED"
]);

export function isTlsError(error) {
    const code = error?.code || error?.causeCode;
    if (typeof code === "string") {
        if (
            code.startsWith("ERR_TLS_") ||
            code.startsWith("ERR_SSL_") ||
            TLS_ERROR_CODES.has(code)
        ) {
            return true;
        }
    }
    return typeof error?.message === "string" && /tls|ssl|certificate/i.test(error.message);
}

function sameIp(first, second) {
    if (net.isIP(first) === 0 || net.isIP(second) === 0) {
        return false;
    }

    try {
        return ipaddr.process(first).toNormalizedString() ===
            ipaddr.process(second).toNormalizedString();
    } catch {
        return false;
    }
}

/*
 * Internal transport core.
 *
 * It pins the connection to the supplied IP and never follows redirects.
 * This core does not enforce public-IP policy; production callers must use
 * the default export below. Tests use this core against local fixtures.
 */
export function requestUrlCore(
    inputUrl,
    pinnedIp,
    { timeoutMs = REQUEST_TIMEOUT_MS, maxResponseBytes = MAX_RESPONSE_BYTES } = {}
) {
    return new Promise((resolve, reject) => {
        let url;

        try {
            url = new URL(inputUrl);
        } catch {
            reject(makeError("Invalid URL", "URL_INVALID", null, { failureCategory: "URL_INVALID" }));
            return;
        }

        if (url.protocol !== "http:" && url.protocol !== "https:") {
            reject(makeError("Unsupported URL protocol", "URL_INVALID", null, { failureCategory: "URL_INVALID" }));
            return;
        }

        if (url.username || url.password) {
            reject(makeError("URL credentials are not allowed", "URL_INVALID", null, { failureCategory: "URL_INVALID" }));
            return;
        }

        if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
            reject(makeError("Invalid request timeout", "REQUEST_TIMEOUT", null, { failureCategory: "REQUEST_TIMEOUT" }));
            return;
        }

        if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1) {
            reject(makeError("Invalid response size limit", "RESPONSE_TOO_LARGE", null, { failureCategory: "RESPONSE_TOO_LARGE" }));
            return;
        }

        const expectedPort = url.protocol === "https:" ? 443 : 80;
        const port = url.port ? Number(url.port) : expectedPort;

        if (!Number.isInteger(port) || port < 1 || port > 65535) {
            reject(makeError("Invalid URL port", "URL_INVALID", null, { failureCategory: "URL_INVALID" }));
            return;
        }

        const family = net.isIP(pinnedIp);

        if (family === 0) {
            reject(makeError("Invalid pinned IP address", "DESTINATION_PROHIBITED", null, { failureCategory: "SSRF_BLOCKED" }));
            return;
        }

        const hostname = url.hostname.replace(/^\[|\]$/g, "");
        const hostnameIsIp = net.isIP(hostname) !== 0;

        // Node may skip DNS lookup when the URL itself contains an IP literal.
        // Never let the URL's IP bypass the selected, validated destination.
        if (hostnameIsIp && !sameIp(hostname, pinnedIp)) {
            reject(makeError("Pinned IP does not match URL IP", "DESTINATION_PROHIBITED", null, { failureCategory: "SSRF_BLOCKED" }));
            return;
        }

        const isHttps = url.protocol === "https:";
        const client = isHttps ? https : http;
        let settled = false;
        let timer;
        let tcpConnected = false;
        let tlsVerified = isHttps ? null : null;

        const finish = (error, result) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);

            if (error) reject(error);
            else resolve(result);
        };

        const options = {
            protocol: url.protocol,
            hostname,
            port,
            method: "GET",
            path: `${url.pathname}${url.search}`,
            agent: false,
            headers: {
                Host: url.host,
                "User-Agent": "LinkGuard/1.0",
                Accept: "*/*",
                "Accept-Encoding": "identity"
            },
            lookup: (_hostname, lookupOptions, callback) => {
                if (lookupOptions?.all) {
                    callback(null, [{ address: pinnedIp, family }]);
                } else {
                    callback(null, pinnedIp, family);
                }
            }
        };

        // Keep certificate verification enabled and preserve the original
        // domain name for TLS SNI and certificate hostname validation.
        if (isHttps && !hostnameIsIp) {
            options.servername = hostname;
        }

        let req;

        try {
            req = client.request(options, (res) => {
                tcpConnected = true;
                if (isHttps && tlsVerified === null) {
                    tlsVerified = true;
                }

                let responseBytes = 0;
                let bodyTruncated = false;

                const cleanupStreams = () => {
                    if (!res.destroyed) res.destroy();
                    if (!req.destroyed) req.destroy();
                };

                const deriveBodyStatus = (bytes, truncated) => {
                    if (res.statusCode === 204 || res.statusCode === 304) {
                        return "not_read";
                    }
                    if (truncated && bytes === 0) {
                        return "not_read";
                    }
                    if (truncated) {
                        return "truncated";
                    }
                    return "full";
                };

                // Attach error handler before inspecting headers or destroying streams
                res.on("error", (error) => {
                    if (settled) return;
                    finish(
                        makeError(
                            error.message || "Response read failed",
                            "REQUEST_FAILED",
                            error?.code,
                            {
                                tcpConnected,
                                tlsVerified,
                                failureCategory: "REQUEST_FAILED"
                            }
                        )
                    );
                    cleanupStreams();
                });

                if (res.statusCode === 204 || res.statusCode === 304) {
                    finish(null, {
                        statusCode: res.statusCode,
                        headers: res.headers,
                        responseBytes: 0,
                        bodyTruncated: false,
                        responseBodyStatus: "not_read",
                        tcpConnected: true,
                        tlsVerified
                    });
                    cleanupStreams();
                    return;
                }

                const rawContentLength = res.headers["content-length"];
                const declaredLength =
                    rawContentLength !== undefined && rawContentLength !== ""
                        ? Number(rawContentLength)
                        : NaN;

                if (
                    Number.isFinite(declaredLength) &&
                    declaredLength > maxResponseBytes
                ) {
                    finish(null, {
                        statusCode: res.statusCode,
                        headers: res.headers,
                        responseBytes: 0,
                        bodyTruncated: true,
                        responseBodyStatus: "not_read",
                        tcpConnected: true,
                        tlsVerified
                    });
                    cleanupStreams();
                    return;
                }

                const contentTypeHeader = String(res.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
                const shouldCollectHtmlText = contentTypeHeader === "text/html" || contentTypeHeader === "application/xhtml+xml";
                const htmlChunks = shouldCollectHtmlText ? [] : null;

                res.on("data", (chunk) => {
                    if (settled) return;

                    if (responseBytes + chunk.length > maxResponseBytes) {
                        const allowed = maxResponseBytes - responseBytes;
                        if (htmlChunks && allowed > 0) {
                            htmlChunks.push(chunk.subarray(0, allowed));
                        }
                        responseBytes = maxResponseBytes;
                        bodyTruncated = true;
                        finish(null, {
                            statusCode: res.statusCode,
                            headers: res.headers,
                            responseBytes,
                            bodyTruncated: true,
                            responseBodyStatus: "truncated",
                            bodyText: htmlChunks ? Buffer.concat(htmlChunks).toString("utf8") : null,
                            tcpConnected: true,
                            tlsVerified
                        });
                        cleanupStreams();
                        return;
                    }

                    if (htmlChunks) {
                        htmlChunks.push(chunk);
                    }
                    responseBytes += chunk.length;
                });

                res.on("end", () => {
                    finish(null, {
                        statusCode: res.statusCode,
                        headers: res.headers,
                        responseBytes,
                        bodyTruncated,
                        responseBodyStatus: deriveBodyStatus(responseBytes, bodyTruncated),
                        bodyText: htmlChunks ? Buffer.concat(htmlChunks).toString("utf8") : null,
                        tcpConnected: true,
                        tlsVerified
                    });
                });

                res.on("close", () => {
                    if (settled) return;

                    if (res.complete) {
                        finish(null, {
                            statusCode: res.statusCode,
                            headers: res.headers,
                            responseBytes,
                            bodyTruncated,
                            responseBodyStatus: deriveBodyStatus(responseBytes, bodyTruncated),
                            bodyText: htmlChunks ? Buffer.concat(htmlChunks).toString("utf8") : null,
                            tcpConnected: true,
                            tlsVerified
                        });
                    } else {
                        finish(
                            makeError("Response stream closed prematurely", "REQUEST_FAILED", null, {
                                tcpConnected,
                                tlsVerified,
                                failureCategory: "REQUEST_FAILED"
                            })
                        );
                    }
                });
            });
        } catch {
            finish(makeError("HTTP request could not be created", "REQUEST_FAILED", null, {
                tcpConnected: false,
                tlsVerified: isHttps ? null : null,
                failureCategory: "TCP_FAILED"
            }));
            return;
        }

        req.on("socket", (socket) => {
            if (!socket.connecting) {
                tcpConnected = true;
            } else {
                socket.on("connect", () => {
                    tcpConnected = true;
                });
            }

            if (isHttps) {
                socket.on("secureConnect", () => {
                    tcpConnected = true;
                    tlsVerified = socket.authorized !== false;
                });
            }
        });

        req.on("error", (error) => {
            if (settled) return;

            if (error.code === "ETIMEDOUT" || error.code === "ABORT_ERR") {
                finish(makeError("Request timed out", "REQUEST_TIMEOUT", error.code, {
                    tcpConnected,
                    tlsVerified: isHttps ? tlsVerified : null,
                    failureCategory: "REQUEST_TIMEOUT"
                }));
            } else if (isTlsError(error)) {
                const detail = error.code ? ` (${error.code})` : "";
                finish(
                    makeError(
                        `TLS handshake or certificate verification failed${detail}`,
                        "REQUEST_FAILED",
                        error.code || "TLS_ERROR",
                        {
                            tcpConnected: true,
                            tlsVerified: false,
                            failureCategory: "TLS_FAILED"
                        }
                    )
                );
            } else {
                const detail = error.code ? ` (${error.code})` : "";
                const category = TCP_ERROR_CODES.has(error.code) ? "TCP_FAILED" : "REQUEST_FAILED";
                finish(
                    makeError(
                        `HTTP request failed${detail}`,
                        "REQUEST_FAILED",
                        error.code,
                        {
                            tcpConnected,
                            tlsVerified: isHttps ? tlsVerified : null,
                            failureCategory: category
                        }
                    )
                );
            }
        });

        timer = setTimeout(() => {
            finish(makeError("Request timed out", "REQUEST_TIMEOUT", null, {
                tcpConnected,
                tlsVerified: isHttps ? tlsVerified : null,
                failureCategory: "REQUEST_TIMEOUT"
            }));
            req.destroy();
        }, timeoutMs);

        req.end();
    });
}

/*
 * Production entry point: do not call the transport core directly from
 * application routes. Public-IP and standard-port policy lives here.
 */
export default function requestUrl(inputUrl, pinnedIp, { timeoutMs = REQUEST_TIMEOUT_MS } = {}) {
    let url;

    try {
        url = new URL(inputUrl);
    } catch {
        throw makeError("Invalid URL", "URL_INVALID", null, { failureCategory: "URL_INVALID" });
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") {
        throw makeError("Unsupported URL protocol", "URL_INVALID", null, { failureCategory: "URL_INVALID" });
    }

    if (url.username || url.password) {
        throw makeError("URL credentials are not allowed", "URL_INVALID", null, { failureCategory: "URL_INVALID" });
    }

    const expectedPort = url.protocol === "https:" ? 443 : 80;
    const port = url.port ? Number(url.port) : expectedPort;

    if (port !== expectedPort) {
        throw makeError("URL port is not allowed", "URL_INVALID", null, { failureCategory: "URL_INVALID" });
    }

    if (!isPublicIp(pinnedIp)) {
        throw makeError("Prohibited destination IP address", "DESTINATION_PROHIBITED", null, { failureCategory: "SSRF_BLOCKED" });
    }

    const hostname = url.hostname.replace(/^\[|\]$/g, "");

    if (net.isIP(hostname) !== 0 && !sameIp(hostname, pinnedIp)) {
        throw makeError("Pinned IP does not match URL IP", "DESTINATION_PROHIBITED", null, { failureCategory: "SSRF_BLOCKED" });
    }

    return requestUrlCore(inputUrl, pinnedIp, {
        timeoutMs: Math.min(timeoutMs, REQUEST_TIMEOUT_MS),
        maxResponseBytes: MAX_RESPONSE_BYTES
    });
}
