import net from "node:net";
import isPublicIp from "./isPublicIp.js";
import validateurl from "./validateurl.js";
import resolveHostname from "./resolveHostname.js";
import requestUrl, { isTlsError } from "./requestUrl.js";
import { analyzeHtmlContent } from "./htmlAnalysis.js";

const INSPECTION_TIMEOUT_MS = 15_000;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function makeError(message, code) {
    const error = new Error(message);
    error.code = code;
    return error;
}

function sanitizeUrlString(input) {
    if (!input || typeof input !== "string") return null;
    try {
        const u = new URL(input);
        u.username = "";
        u.password = "";
        u.hash = "";
        return u.href;
    } catch {
        return null;
    }
}

function normalizeUrl(input) {
    let url;

    try {
        url = new URL(input);
    } catch {
        throw makeError("Invalid URL", "URL_INVALID");
    }

    if (!validateurl(input)) {
        throw makeError("Only absolute HTTP and HTTPS URLs are allowed", "URL_INVALID");
    }

    if (url.username || url.password) {
        throw makeError("URL credentials are not allowed", "URL_CREDENTIALS_REJECTED");
    }

    const expectedPort = url.protocol === "https:" ? 443 : 80;
    const port = url.port ? Number(url.port) : expectedPort;

    if (port !== expectedPort) {
        throw makeError("URL port is not allowed", "URL_INVALID");
    }

    url.hash = "";
    return url;
}

function remainingTime(deadline) {
    const remaining = deadline - Date.now();

    if (remaining <= 0) {
        throw makeError("Inspection deadline exceeded", "INSPECTION_TIMEOUT");
    }

    return remaining;
}

function safeResolveLocation(location, currentUrl) {
    if (typeof location !== "string") return null;
    try {
        const resolved = new URL(location, currentUrl).href;
        return sanitizeUrlString(resolved) || location;
    } catch {
        return location;
    }
}

function getSecurityHeaders(headers = {}) {
    const present = name =>
        typeof headers[name] === "string" && headers[name].trim() !== "";

    const rawCsp = typeof headers["content-security-policy"] === "string"
        ? headers["content-security-policy"]
        : "";
    const cspHasFrameAncestors = /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(rawCsp);

    return {
        strictTransportSecurity: present("strict-transport-security"),
        contentSecurityPolicy: present("content-security-policy"),
        xContentTypeOptions: present("x-content-type-options"),
        xFrameOptions: present("x-frame-options"),
        referrerPolicy: present("referrer-policy"),
        permissionsPolicy: present("permissions-policy"),
        cspHasFrameAncestors
    };
}

function deriveResponseBodyStatus(response) {
    if (!response) return "not_read";
    if (
        response.responseBodyStatus === "full" ||
        response.responseBodyStatus === "truncated" ||
        response.responseBodyStatus === "not_read"
    ) {
        return response.responseBodyStatus;
    }
    if (response.statusCode === 204 || response.statusCode === 304) {
        return "not_read";
    }
    const bytes = response.responseBytes ?? 0;
    const truncated = Boolean(response.bodyTruncated);
    if (truncated && bytes === 0) {
        return "not_read";
    }
    if (truncated) {
        return "truncated";
    }
    return "full";
}

function deriveAggregateTelemetry(hopTelemetry, finalDestinationReached) {
    const hops = Array.isArray(hopTelemetry) ? hopTelemetry : [];
    const dnsResolved = hops.some(h => h.dnsResolved === true);
    const tcpConnected = hops.some(h => h.tcpConnected === true);
    const anyTlsFailed = hops.some(h => h.tlsVerified === false);
    const anyTlsVerified = hops.some(h => h.tlsVerified === true);
    const tlsVerified = anyTlsFailed ? false : (anyTlsVerified ? true : null);
    const httpResponseReceived = hops.some(h => h.httpResponseReceived === true);

    const finalHop = hops.length > 0 ? hops[hops.length - 1] : null;
    const responseMetadataInspected = Boolean(
        finalDestinationReached &&
        finalHop &&
        finalHop.httpResponseReceived === true
    );

    const responseBodyStatus = responseMetadataInspected
        ? (finalHop.responseBodyStatus || "not_read")
        : "not_read";

    return {
        dnsResolved,
        tcpConnected,
        tlsVerified,
        httpResponseReceived,
        finalDestinationReached: Boolean(finalDestinationReached),
        responseMetadataInspected,
        responseBodyStatus
    };
}

function mapFailureCategory(error) {
    if (error?.failureCategory) return error.failureCategory;
    const code = error?.code;
    if (code === "DESTINATION_PROHIBITED") return "SSRF_BLOCKED";
    if (code === "URL_INVALID") return "URL_INVALID";
    if (code === "HOSTNAME_INVALID") return "HOSTNAME_INVALID";
    if (code === "DNS_TIMEOUT") return "DNS_TIMEOUT";
    if (code === "DNS_FAILED") return "DNS_FAILED";
    if (code === "REQUEST_TIMEOUT") return "REQUEST_TIMEOUT";
    if (code === "INSPECTION_TIMEOUT") return "INSPECTION_TIMEOUT";
    if (code === "REDIRECT_LOOP") return "REDIRECT_LOOP";
    if (code === "REDIRECT_LIMIT") return "REDIRECT_LIMIT";
    if (isTlsError(error)) return "TLS_FAILED";
    if (code === "REQUEST_FAILED") {
        const cause = error?.causeCode;
        if (cause && ["ECONNREFUSED", "ECONNRESET", "EHOSTUNREACH", "ENETUNREACH", "EPIPE"].includes(cause)) {
            return "TCP_FAILED";
        }
        return "REQUEST_FAILED";
    }
    return "REQUEST_FAILED";
}

function attachPartialEvidence(error, originalUrl, currentUrl, redirectChain, hopTelemetry) {
    const telemetry = deriveAggregateTelemetry(hopTelemetry, false);

    error.partialInspection = {
        originalUrl,
        finalUrl: currentUrl,
        statusCode: null,
        redirectCount: redirectChain.length,
        redirectChain: [...redirectChain],
        hopTelemetry: [...hopTelemetry],
        telemetry,
        contentType: null,
        responseBytes: null,
        bodyTruncated: false,
        responseBodyStatus: telemetry.responseBodyStatus,
        inspectionStatus: "partial",
        securityHeaders: null
    };

    // Only label this a blocked redirect if security policy prohibited the destination after a redirect.
    if (
        error?.code === "DESTINATION_PROHIBITED" &&
        redirectChain.length > 0 &&
        currentUrl !== originalUrl
    ) {
        error.blockedUrl = currentUrl;
    }

    return error;
}

async function inspectUrl(inputUrl, dependencies = {}) {
    const resolver = dependencies.resolveHostname ?? resolveHostname;
    const requester = dependencies.requestUrl ?? requestUrl;
    const deadlineMs = dependencies.deadlineMs ?? INSPECTION_TIMEOUT_MS;

    const deadline = Date.now() + deadlineMs;
    const deadlineSignal = AbortSignal.timeout(deadlineMs);

    let currentUrl = normalizeUrl(inputUrl).href;
    let currentRequestedUrl = sanitizeUrlString(inputUrl) || currentUrl;
    const originalUrl = currentUrl;
    const visited = new Set([currentUrl]);
    const redirectChain = [];
    const hopTelemetry = [];

    while (true) {
        let url;
        try {
            remainingTime(deadline);
            url = normalizeUrl(currentUrl);
        } catch (error) {
            hopTelemetry.push({
                hopIndex: hopTelemetry.length,
                requestedUrl: currentRequestedUrl,
                normalizedUrl: currentUrl,
                hostname: null,
                protocol: null,
                resolvedIps: [],
                pinnedIp: null,
                dnsResolved: false,
                tcpConnected: false,
                tlsVerified: null,
                httpResponseReceived: false,
                destinationContacted: false,
                statusCode: null,
                redirectStatus: null,
                locationTarget: null,
                contentType: null,
                responseBytes: null,
                bodyTruncated: false,
                responseBodyStatus: "not_read",
                failureCategory: mapFailureCategory(error),
                failureMessage: error.message,
                isFinalDestination: true
            });
            throw attachPartialEvidence(error, originalUrl, currentUrl, redirectChain, hopTelemetry);
        }

        const hostname = url.hostname.replace(/^\[|\]$/g, "");
        const protocol = url.protocol;
        const isHttps = protocol === "https:";

        const hop = {
            hopIndex: hopTelemetry.length,
            requestedUrl: currentRequestedUrl,
            normalizedUrl: currentUrl,
            hostname,
            protocol,
            resolvedIps: [],
            pinnedIp: null,
            dnsResolved: false,
            tcpConnected: false,
            tlsVerified: null,
            httpResponseReceived: false,
            destinationContacted: false,
            statusCode: null,
            redirectStatus: null,
            locationTarget: null,
            contentType: null,
            responseBytes: null,
            bodyTruncated: false,
            responseBodyStatus: "not_read",
            failureCategory: null,
            failureMessage: null,
            isFinalDestination: false
        };

        if (net.isIP(hostname) !== 0 && !isPublicIp(hostname)) {
            hop.failureCategory = "SSRF_BLOCKED";
            hop.failureMessage = "Prohibited destination IP address";
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                makeError("Prohibited destination IP address", "DESTINATION_PROHIBITED"),
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        let addresses;

        try {
            addresses = await resolver(hostname, { signal: deadlineSignal });
        } catch (error) {
            if (deadlineSignal.aborted || Date.now() >= deadline) {
                const timeoutErr = makeError("Inspection deadline exceeded", "INSPECTION_TIMEOUT");
                hop.failureCategory = "INSPECTION_TIMEOUT";
                hop.failureMessage = timeoutErr.message;
                hop.isFinalDestination = true;
                hopTelemetry.push(hop);
                throw attachPartialEvidence(
                    timeoutErr,
                    originalUrl,
                    currentUrl,
                    redirectChain,
                    hopTelemetry
                );
            }

            if (
                error?.code === "DESTINATION_PROHIBITED" ||
                error?.code === "HOSTNAME_INVALID"
            ) {
                hop.failureCategory = mapFailureCategory(error);
                hop.failureMessage = error.message;
                hop.isFinalDestination = true;
                hopTelemetry.push(hop);
                throw attachPartialEvidence(
                    error,
                    originalUrl,
                    currentUrl,
                    redirectChain,
                    hopTelemetry
                );
            }

            const dnsErr = makeError(
                error?.code === "DNS_TIMEOUT"
                    ? "DNS resolution timed out"
                    : "Could not resolve destination hostname",
                error?.code === "DNS_TIMEOUT" ? "DNS_TIMEOUT" : "DNS_FAILED"
            );
            hop.failureCategory = mapFailureCategory(dnsErr);
            hop.failureMessage = dnsErr.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                dnsErr,
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        try {
            remainingTime(deadline);
        } catch (error) {
            hop.failureCategory = "INSPECTION_TIMEOUT";
            hop.failureMessage = error.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(error, originalUrl, currentUrl, redirectChain, hopTelemetry);
        }

        if (!Array.isArray(addresses) || addresses.length === 0) {
            const noIpErr = makeError("Hostname has no usable IP addresses", "DNS_FAILED");
            hop.failureCategory = "DNS_FAILED";
            hop.failureMessage = noIpErr.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                noIpErr,
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        if (!addresses.every(address =>
            typeof address === "string" && isPublicIp(address)
        )) {
            const ssrfErr = makeError(
                "Hostname resolves to a prohibited IP address",
                "DESTINATION_PROHIBITED"
            );
            hop.resolvedIps = addresses.filter(a => typeof a === "string");
            hop.failureCategory = "SSRF_BLOCKED";
            hop.failureMessage = ssrfErr.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                ssrfErr,
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        const pinnedIp = addresses[0];

        if (net.isIP(pinnedIp) === 0) {
            const invalidIpErr = makeError("Invalid destination IP address", "DNS_FAILED");
            hop.failureCategory = "DNS_FAILED";
            hop.failureMessage = invalidIpErr.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                invalidIpErr,
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        hop.dnsResolved = true;
        hop.resolvedIps = [...addresses];
        hop.pinnedIp = pinnedIp;

        let response;

        try {
            response = await requester(currentUrl, pinnedIp, {
                timeoutMs: Math.min(5000, remainingTime(deadline))
            });
        } catch (error) {
            if (Date.now() >= deadline || error?.code === "INSPECTION_TIMEOUT") {
                const timeoutErr = makeError("Inspection deadline exceeded", "INSPECTION_TIMEOUT");
                hop.tcpConnected = Boolean(error?.tcpConnected);
                hop.tlsVerified = isHttps ? (error?.tlsVerified ?? null) : null;
                hop.destinationContacted = hop.tcpConnected;
                hop.failureCategory = "INSPECTION_TIMEOUT";
                hop.failureMessage = timeoutErr.message;
                hop.isFinalDestination = true;
                hopTelemetry.push(hop);
                throw attachPartialEvidence(
                    timeoutErr,
                    originalUrl,
                    currentUrl,
                    redirectChain,
                    hopTelemetry
                );
            }

            const finalError = error?.code
                ? error
                : makeError("HTTP or TLS request failed", "REQUEST_FAILED");
            const tlsFail = isHttps && (finalError.tlsVerified === false || isTlsError(finalError) || finalError.failureCategory === "TLS_FAILED");

            hop.tcpConnected = finalError.tcpConnected !== undefined
                ? Boolean(finalError.tcpConnected)
                : tlsFail;
            hop.tlsVerified = isHttps
                ? (tlsFail ? false : (finalError.tlsVerified ?? null))
                : null;
            hop.destinationContacted = hop.tcpConnected;
            hop.failureCategory = tlsFail ? "TLS_FAILED" : mapFailureCategory(finalError);
            hop.failureMessage = finalError.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);

            throw attachPartialEvidence(
                finalError,
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        hop.tcpConnected = response.tcpConnected !== undefined ? Boolean(response.tcpConnected) : true;
        hop.tlsVerified = isHttps
            ? (response.tlsVerified !== undefined ? response.tlsVerified : true)
            : null;
        hop.destinationContacted = true;
        hop.httpResponseReceived = true;
        hop.statusCode = response.statusCode;

        try {
            remainingTime(deadline);
        } catch (error) {
            hop.failureCategory = "INSPECTION_TIMEOUT";
            hop.failureMessage = error.message;
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(error, originalUrl, currentUrl, redirectChain, hopTelemetry);
        }

        const rawContentType = response.headers?.["content-type"];
        const contentType = typeof rawContentType === "string"
            ? rawContentType.split(";")[0].trim()
            : null;
        const bodyStatus = deriveResponseBodyStatus(response);

        hop.contentType = contentType;
        hop.responseBytes = response.responseBytes ?? 0;
        hop.bodyTruncated = Boolean(response.bodyTruncated);
        hop.responseBodyStatus = bodyStatus;

        const location = response.headers?.location;
        const is3xx = response.statusCode >= 300 && response.statusCode < 400;

        if (!REDIRECT_STATUSES.has(response.statusCode) || !location) {
            hop.isFinalDestination = true;
            if (is3xx) {
                hop.failureCategory = "UNHANDLED_REDIRECT";
                hop.failureMessage = !location
                    ? `HTTP ${response.statusCode} redirect response missing Location header`
                    : `Unhandled HTTP ${response.statusCode} redirect status`;
            }
            hopTelemetry.push(hop);

            const telemetry = deriveAggregateTelemetry(hopTelemetry, true);

            return {
                originalUrl,
                finalUrl: currentUrl,
                statusCode: response.statusCode,
                redirectCount: redirectChain.length,
                redirectChain,
                hopTelemetry,
                telemetry,
                contentType,
                responseBytes: response.responseBytes,
                bodyTruncated: Boolean(response.bodyTruncated),
                responseBodyStatus: bodyStatus,
                inspectionStatus: "completed",
                securityHeaders: getSecurityHeaders(response.headers),
                htmlAnalysis: response.bodyText ? analyzeHtmlContent(response.bodyText, currentUrl) : null
            };
        }

        hop.redirectStatus = response.statusCode;

        if (redirectChain.length >= MAX_REDIRECTS) {
            hop.locationTarget = safeResolveLocation(location, currentUrl);
            hop.failureCategory = "REDIRECT_LIMIT";
            hop.failureMessage = "Redirect limit exceeded";
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                makeError("Redirect limit exceeded", "REDIRECT_LIMIT"),
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        let nextUrl;
        let nextRequestedUrl;

        try {
            const resolvedTarget = new URL(location, currentUrl);
            nextRequestedUrl = sanitizeUrlString(resolvedTarget.href) || String(location);
            nextUrl = normalizeUrl(resolvedTarget.href).href;
        } catch (error) {
            hop.locationTarget = typeof location === "string" ? location : null;
            hop.failureCategory = mapFailureCategory(error);
            hop.failureMessage = error?.message || "Invalid redirect destination";
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                error?.code
                    ? error
                    : makeError("Invalid redirect destination", "URL_INVALID"),
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        hop.locationTarget = nextUrl;

        if (visited.has(nextUrl)) {
            hop.failureCategory = "REDIRECT_LOOP";
            hop.failureMessage = "Redirect loop detected";
            hop.isFinalDestination = true;
            hopTelemetry.push(hop);
            throw attachPartialEvidence(
                makeError("Redirect loop detected", "REDIRECT_LOOP"),
                originalUrl,
                currentUrl,
                redirectChain,
                hopTelemetry
            );
        }

        hopTelemetry.push(hop);

        redirectChain.push({
            statusCode: response.statusCode,
            from: currentUrl,
            to: nextUrl
        });

        visited.add(nextUrl);
        currentUrl = nextUrl;
        currentRequestedUrl = nextRequestedUrl;
    }
}

export { getSecurityHeaders, deriveAggregateTelemetry, deriveResponseBodyStatus };
export default inspectUrl;
