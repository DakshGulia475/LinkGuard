import net from "node:net";
import { parse as parseDomain } from "tldts";
import isPublicIp from "./isPublicIp.js";
import { isShortenerHostname } from "./shorteners.js";
import { analyzeRedirects, extractHostInfo } from "./classifyRedirects.js";
import { isTlsError } from "./requestUrl.js";
import { analyzeLexicalUrl } from "./lexicalAnalysis.js";

const DEEP_SUBDOMAIN_THRESHOLD = 3;

const INSPECTION_ERROR_LABELS = {
    URL_INVALID: "URL syntax or protocol is invalid",
    URL_CREDENTIALS_REJECTED: "Embedded credentials in the URL were rejected by input validation",
    HOSTNAME_INVALID: "Destination hostname syntax is invalid or reserved",
    DESTINATION_PROHIBITED: "Destination is prohibited by SSRF security policy",
    DNS_TIMEOUT: "DNS resolution timed out",
    DNS_FAILED: "DNS resolution failed",
    REQUEST_TIMEOUT: "Target HTTP/TLS request timed out",
    INSPECTION_TIMEOUT: "Inspection deadline exceeded",
    REDIRECT_LIMIT: "Maximum redirect limit exceeded",
    REDIRECT_LOOP: "Redirect loop detected"
};

function addSignal(signals, id, severity, message, evidence = {}, { points = 0, category = null } = {}) {
    signals.push({
        id,
        severity,
        message,
        points,
        category: category || id.split(".")[0],
        evidence
    });
}

function safeUrl(input) {
    if (!input || typeof input !== "string") return null;
    try {
        const url = new URL(input);
        url.username = "";
        url.password = "";
        url.hash = "";
        return url.href;
    } catch {
        return null;
    }
}

function describeInspectionError(inspectionError) {
    if (!inspectionError) {
        return null;
    }

    const code = inspectionError.code ?? "INSPECTION_FAILED";
    if (code !== "DNS_FAILED" && INSPECTION_ERROR_LABELS[code]) {
        return INSPECTION_ERROR_LABELS[code];
    }

    if (typeof inspectionError.message === "string" && inspectionError.message.trim()) {
        return inspectionError.message.trim();
    }

    if (INSPECTION_ERROR_LABELS[code]) {
        return INSPECTION_ERROR_LABELS[code];
    }

    return "HTTP inspection failed";
}

function getHostname(input) {
    try {
        return new URL(input).hostname.replace(/^\[|\]$/g, "");
    } catch {
        return null;
    }
}

function safeDecode(value) {
    if (!value) return "";
    try {
        return decodeURIComponent(value);
    } catch {
        return value;
    }
}

function detectUserinfoSpoof(parsed, actualHost) {
    const rawUser = safeDecode(parsed.username || "").trim();
    if (!rawUser) {
        return { isSpoof: false, spoofTarget: null };
    }

    // URL scheme inside username (e.g., https://paypal.com@evil.com or http://... )
    if (/^https?:\/\//i.test(rawUser)) {
        return { isSpoof: true, spoofTarget: rawUser.slice(0, 120) };
    }

    if (rawUser.includes("@")) {
        return { isSpoof: false, spoofTarget: null };
    }

    const candidate = rawUser.toLowerCase().replace(/\.$/, "");
    if (net.isIP(candidate) !== 0) {
        return {
            isSpoof: candidate !== actualHost,
            spoofTarget: candidate
        };
    }

    const parsedCandidate = parseDomain(candidate, { allowPrivateDomains: false });
    if (
        (parsedCandidate.isIcann === true || /^www\./i.test(candidate)) &&
        candidate !== actualHost
    ) {
        return { isSpoof: true, spoofTarget: candidate };
    }

    return { isSpoof: false, spoofTarget: null };
}

function countSubdomainLabels(hostname) {
    if (!hostname || net.isIP(hostname) !== 0) return 0;
    const parsed = parseDomain(hostname, { allowPrivateDomains: false });
    if (parsed.domain) {
        return parsed.subdomain
            ? parsed.subdomain.split(".").filter(Boolean).length
            : 0;
    }
    const labels = hostname.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
    return Math.max(0, labels.length - 2);
}

function hasTlsIdentityMismatch(inspectionError, hopTelemetry) {
    if (
        inspectionError?.causeCode === "ERR_TLS_CERT_ALTNAME_INVALID" ||
        (typeof inspectionError?.message === "string" &&
            /ERR_TLS_CERT_ALTNAME_INVALID|altname|hostname.*mismatch|subject.*does not match/i.test(
                inspectionError.message
            ))
    ) {
        return true;
    }
    return Array.isArray(hopTelemetry) && hopTelemetry.some(
        h =>
            h.failureCategory === "TLS_FAILED" &&
            typeof h.failureMessage === "string" &&
            /ERR_TLS_CERT_ALTNAME_INVALID|altname|hostname.*mismatch/i.test(h.failureMessage)
    );
}

function hasAnyTlsFailure(inspectionError, hopTelemetry) {
    if (Array.isArray(hopTelemetry) && hopTelemetry.some(h => h.tlsVerified === false || h.failureCategory === "TLS_FAILED")) {
        return true;
    }
    if (inspectionError && isTlsError(inspectionError)) {
        return true;
    }
    return false;
}

function determineHttpHopContacted(parsed, inspection, inspectionError, hopTelemetry, redirectChain) {
    if (Array.isArray(hopTelemetry) && hopTelemetry.length > 0) {
        return hopTelemetry.some(h => h.destinationContacted && h.protocol === "http:");
    }
    if (inspection) {
        if (parsed.protocol === "http:") return true;
        return redirectChain.some(hop => {
            try {
                return new URL(hop.from).protocol === "http:" || new URL(hop.to).protocol === "http:";
            } catch {
                return false;
            }
        });
    }
    if (!inspection && !inspectionError) {
        return parsed.protocol === "http:";
    }
    // Partial inspection error without hopTelemetry
    if (redirectChain.length > 0) {
        return redirectChain.some(hop => {
            try {
                return new URL(hop.from).protocol === "http:";
            } catch {
                return false;
            }
        });
    }
    return false;
}

function analyzeUrlDetailed(inputUrl, inspection = null, inspectionError = null) {
    const signals = [];
    let parsed;

    try {
        parsed = new URL(inputUrl);
    } catch {
        addSignal(
            signals,
            "inspection.failed",
            "info",
            "The URL syntax is invalid and could not be parsed.",
            { code: inspectionError?.code || "URL_INVALID" }
        );
        return {
            signals,
            redirectAnalysis: analyzeRedirects({ initialUrl: inputUrl }),
            tlsFailed: false
        };
    }

    const result = inspection ?? inspectionError?.partialInspection ?? null;
    const hopTelemetry = result?.hopTelemetry ?? [];
    const redirectChain = result?.redirectChain ?? [];
    const initialUrl = safeUrl(result?.originalUrl ?? inputUrl) ?? safeUrl(inputUrl);
    const finalUrl = safeUrl(result?.finalUrl) ?? initialUrl;
    const initialHostname = getHostname(inputUrl)?.toLowerCase() ?? null;
    const finalInfo = finalUrl ? extractHostInfo(finalUrl) : null;

    // 1. Embedded credentials (never leak raw credentials in evidence)
    if (parsed.username || parsed.password) {
        const spoofCheck = detectUserinfoSpoof(parsed, initialHostname || "");
        if (spoofCheck.isSpoof) {
            addSignal(
                signals,
                "url.userinfo_spoof",
                "high",
                "The URL embeds domain-like credentials before '@' that appear to spoof a different domain. Embedded credentials are rejected and never transmitted.",
                {
                    usernamePresent: Boolean(parsed.username),
                    passwordPresent: Boolean(parsed.password),
                    spoofedPatternDetected: true
                },
                { points: 35, category: "url" }
            );
        } else {
            addSignal(
                signals,
                "url.userinfo",
                "warning",
                "The URL contains embedded user-information fields. Verify the actual destination before trusting it.",
                {
                    usernamePresent: Boolean(parsed.username),
                    passwordPresent: Boolean(parsed.password)
                },
                { points: 10, category: "url" }
            );
        }
    }

    // 2. Protocol signals:
    // - url.https: final URL uses HTTPS, even if an earlier hop used HTTP.
    // - url.http: at least one HTTP hop was actually contacted.
    const finalProtocol = finalInfo?.protocol || parsed.protocol;
    if (finalProtocol === "https:") {
        addSignal(
            signals,
            "url.https",
            "info",
            "The destination URL uses HTTPS.",
            { protocol: "https:" },
            { points: 0, category: "url" }
        );
    }

    const httpHopContacted = determineHttpHopContacted(
        parsed,
        inspection,
        inspectionError,
        hopTelemetry,
        redirectChain
    );
    if (httpHopContacted) {
        addSignal(
            signals,
            "url.http",
            "warning",
            "At least one unencrypted HTTP hop was contacted during inspection. This weakens transport security posture.",
            { protocol: "http:", contacted: true },
            { points: 0, category: "url" }
        );
    }

    // 3. Public IP literal in initial URL (private IPs are handled as SSRF policy blocks)
    if (initialHostname && net.isIP(initialHostname) !== 0 && isPublicIp(initialHostname)) {
        addSignal(
            signals,
            "url.ip_host",
            "warning",
            "The initial URL uses a public IP address instead of a domain name.",
            { hostname: initialHostname },
            { points: 10, category: "url" }
        );
    }

    // 4. Punycode hostname (deduplicated across chain)
    const candidateHosts = new Set();
    if (initialHostname) candidateHosts.add(initialHostname);
    for (const h of hopTelemetry) {
        if (h.hostname) candidateHosts.add(h.hostname.toLowerCase());
    }
    const punycodeHost = [...candidateHosts].find(h =>
        h.split(".").some(label => label.startsWith("xn--"))
    );
    if (punycodeHost) {
        addSignal(
            signals,
            "url.punycode",
            "warning",
            "The hostname contains a punycode label. Inspect it carefully for possible lookalike characters.",
            { hostname: punycodeHost },
            { points: 10, category: "url" }
        );
    }

    // 5. Deep subdomain (documented threshold: >= 3 subdomain labels beyond registrable domain)
    const subdomainDepth = initialHostname ? countSubdomainLabels(initialHostname) : 0;
    if (subdomainDepth >= DEEP_SUBDOMAIN_THRESHOLD) {
        addSignal(
            signals,
            "url.deep_subdomain",
            "warning",
            `The hostname uses ${subdomainDepth} subdomain levels (threshold: ${DEEP_SUBDOMAIN_THRESHOLD}+), which can be used to obscure the true registrable domain.`,
            {
                hostname: initialHostname,
                subdomainDepth,
                threshold: DEEP_SUBDOMAIN_THRESHOLD
            },
            { points: 10, category: "url" }
        );
    }

    // 6. Curated shortener check on initial hostname
    if (initialHostname && isShortenerHostname(initialHostname)) {
        addSignal(
            signals,
            "url.shortener",
            "info",
            "The initial URL uses a known link-shortening service. A shortener alone is not malicious, but conceals the final destination until followed.",
            { hostname: initialHostname },
            { points: 5, category: "url" }
        );
    }

    // 6b. Lexical & homograph / typosquatting / path & query pattern analysis
    const lexicalSignals = analyzeLexicalUrl(parsed);
    for (const lSignal of lexicalSignals) {
        signals.push(lSignal);
    }

    // 7. Redirect classification & scoring
    const redirectAnalysis = analyzeRedirects({
        initialUrl: initialUrl || inputUrl,
        redirectChain,
        hopTelemetry,
        inspectionError
    });

    for (const rSignal of redirectAnalysis.signals) {
        signals.push(rSignal);
    }

    // 8. TLS failure & identity mismatch (only +15 when corroborated by deception evidence)
    const tlsFailed = hasAnyTlsFailure(inspectionError, hopTelemetry);
    if (tlsFailed) {
        const identityMismatch = hasTlsIdentityMismatch(inspectionError, hopTelemetry);
        const corroboratingIds = new Set([
            "url.punycode",
            "url.userinfo",
            "url.userinfo_spoof",
            "url.deep_subdomain",
            "url.ip_host",
            "redirect.cross_domain",
            "redirect.domain_to_ip",
            "redirect.cross_domain_downgrade",
            "redirect.suspicious_chain"
        ]);
        const corroborators = signals
            .filter(s => corroboratingIds.has(s.id))
            .map(s => s.id);

        if (identityMismatch && corroborators.length > 0) {
            addSignal(
                signals,
                "tls.identity_mismatch",
                "high",
                "TLS certificate identity verification failed and is corroborated by URL or redirect deception indicators.",
                {
                    causeCode: inspectionError?.causeCode || "ERR_TLS_CERT_ALTNAME_INVALID",
                    corroboratedBy: corroborators
                },
                { points: 15, category: "tls" }
            );
        } else {
            addSignal(
                signals,
                "tls.verification_failed",
                "warning",
                identityMismatch
                    ? "TLS certificate hostname verification failed without corroborating deception indicators. This forces WEAK security posture."
                    : "TLS handshake or certificate verification failed. This forces WEAK security posture.",
                {
                    causeCode: inspectionError?.causeCode || "TLS_FAILED",
                    identityMismatch,
                    corroborated: false
                },
                { points: 0, category: "tls" }
            );
        }
    }

    // 9. HTTP response & failure signals
    if (inspection) {
        addSignal(
            signals,
            "http.status",
            "info",
            `HTTP ${inspection.statusCode} response received.`,
            { statusCode: inspection.statusCode },
            { points: 0, category: "http" }
        );

        if (inspection.statusCode >= 300 && inspection.statusCode < 400) {
            addSignal(
                signals,
                "http.unhandled_redirect",
                "info",
                `Received an unhandled HTTP ${inspection.statusCode} redirect response (unsupported redirect status or missing Location header).`,
                { statusCode: inspection.statusCode },
                { points: 0, category: "http" }
            );
        }

        if (inspection.contentType) {
            addSignal(
                signals,
                "http.content_type",
                "info",
                "The response declared a content type.",
                { contentType: inspection.contentType },
                { points: 0, category: "http" }
            );
        }

        if (inspection.bodyTruncated || inspection.responseBodyStatus === "truncated") {
            addSignal(
                signals,
                "http.body_truncated",
                "info",
                "Response body reading stopped at the inspection size limit; HTTP status and headers were captured.",
                {
                    responseBytes: inspection.responseBytes ?? 0,
                    bodyTruncated: true,
                    responseBodyStatus: inspection.responseBodyStatus || "truncated"
                },
                { points: 0, category: "http" }
            );
        } else if (inspection.responseBodyStatus === "not_read") {
            addSignal(
                signals,
                "http.body_not_read",
                "info",
                "Response body was not read (empty/header-only status or oversized declared Content-Length); response metadata was captured.",
                {
                    statusCode: inspection.statusCode,
                    responseBodyStatus: "not_read"
                },
                { points: 0, category: "http" }
            );
        }
    } else if (inspectionError) {
        const reason = describeInspectionError(inspectionError);
        const evidence = {
            code: inspectionError.code ?? "INSPECTION_FAILED",
            reason
        };

        if (inspectionError.causeCode) {
            evidence.causeCode = inspectionError.causeCode;
        }

        addSignal(
            signals,
            "inspection.failed",
            "info",
            `The inspection did not complete (${reason}). This does not by itself indicate maliciousness.`,
            evidence,
            { points: 0, category: "http" }
        );
    }

    return {
        signals,
        redirectAnalysis,
        tlsFailed
    };
}

function analyzeUrl(inputUrl, inspection = null, inspectionError = null) {
    return analyzeUrlDetailed(inputUrl, inspection, inspectionError).signals;
}

export {
    safeUrl,
    describeInspectionError,
    analyzeUrlDetailed,
    DEEP_SUBDOMAIN_THRESHOLD,
    detectUserinfoSpoof,
    countSubdomainLabels
};
export default analyzeUrl;
