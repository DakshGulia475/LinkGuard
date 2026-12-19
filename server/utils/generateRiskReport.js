import { analyzeUrlDetailed, safeUrl, describeInspectionError } from "./analyzeUrl.js";
import { deriveAggregateTelemetry } from "./inspectUrl.js";

const DOCUMENT_CONTENT_TYPES = new Set([
    "text/html",
    "application/xhtml+xml"
]);

const REJECTED_INPUT_CODES = new Set([
    "URL_INVALID",
    "URL_CREDENTIALS_REJECTED",
    "HOSTNAME_INVALID"
]);

function isDocumentContentType(contentType) {
    if (!contentType || typeof contentType !== "string") return false;
    const normalized = contentType.split(";")[0].trim().toLowerCase();
    return DOCUMENT_CONTENT_TYPES.has(normalized);
}

function classifyPolicy(inspection, inspectionError, hopTelemetry) {
    const anyContacted = Array.isArray(hopTelemetry) && hopTelemetry.some(h => h.destinationContacted);

    if (
        !anyContacted &&
        inspectionError &&
        REJECTED_INPUT_CODES.has(inspectionError.code)
    ) {
        return {
            policyStatus: "REJECTED_INPUT",
            policyExplanation: describeInspectionError(inspectionError) || "Input URL failed syntax or validation checks before network inspection."
        };
    }

    if (
        inspectionError?.code === "DESTINATION_PROHIBITED" ||
        hopTelemetry.some(h => h.failureCategory === "SSRF_BLOCKED")
    ) {
        const blockedRedirect = Boolean(inspectionError?.blockedUrl || hopTelemetry.length > 1);
        return {
            policyStatus: "BLOCKED_SSRF",
            policyExplanation: blockedRedirect
                ? "Inspection followed earlier public hops and blocked a redirect targeting a prohibited private, loopback, link-local, or internal destination without contacting it."
                : "Target resolved or pointed to a prohibited private, loopback, link-local, or internal destination and was blocked without contacting it."
        };
    }

    return {
        policyStatus: "ALLOWED",
        policyExplanation: "URL passed syntax validation and SSRF destination checks."
    };
}

function resolveTelemetry(inspection, partial, hopTelemetry, inspectionError) {
    if (inspection?.telemetry) {
        return inspection.telemetry;
    }
    if (partial?.telemetry) {
        return partial.telemetry;
    }
    if (hopTelemetry.length > 0) {
        return deriveAggregateTelemetry(hopTelemetry, Boolean(inspection));
    }

    // Fallback for unit tests passing mocked `completedInspection` without hopTelemetry
    if (inspection) {
        const isHttps = (() => {
            try {
                return new URL(inspection.finalUrl || inspection.originalUrl).protocol === "https:";
            } catch {
                return false;
            }
        })();
        const status = inspection.statusCode;
        const bodyStatus =
            inspection.responseBodyStatus ||
            (status === 204 || status === 304
                ? "not_read"
                : inspection.bodyTruncated && (inspection.responseBytes ?? 0) === 0
                    ? "not_read"
                    : inspection.bodyTruncated
                        ? "truncated"
                        : "full");

        return {
            dnsResolved: true,
            tcpConnected: true,
            tlsVerified: isHttps ? true : null,
            httpResponseReceived: typeof status === "number",
            finalDestinationReached: true,
            responseMetadataInspected: typeof status === "number",
            responseBodyStatus: bodyStatus
        };
    }

    // Fallback for mocked `inspectionError` without hopTelemetry
    const hasPartialChain = Boolean(partial?.redirectChain?.length > 0);
    const code = inspectionError?.code;
    const tlsFailed = Boolean(
        inspectionError?.causeCode &&
        /CERT|TLS|SSL/i.test(inspectionError.causeCode)
    );

    return {
        dnsResolved: hasPartialChain || code === "REQUEST_TIMEOUT" || code === "REQUEST_FAILED" || tlsFailed,
        tcpConnected: hasPartialChain || tlsFailed,
        tlsVerified: tlsFailed ? false : null,
        httpResponseReceived: hasPartialChain,
        finalDestinationReached: false,
        responseMetadataInspected: false,
        responseBodyStatus: "not_read"
    };
}

function classifyConfidence({ policyStatus, telemetry, inspection, inspectionError, hopTelemetry }) {
    if (policyStatus === "REJECTED_INPUT") {
        return {
            inspectionConfidence: "NONE",
            confidenceReason: "Inspection did not run because the submitted input was rejected before network resolution."
        };
    }

    if (policyStatus === "BLOCKED_SSRF") {
        if (telemetry.tcpConnected || telemetry.httpResponseReceived) {
            return {
                inspectionConfidence: "LIMITED",
                confidenceReason: "Earlier hops were inspected, but traversal terminated when a redirect targeted a prohibited SSRF destination."
            };
        }
        return {
            inspectionConfidence: "NONE",
            confidenceReason: "Target was blocked by SSRF policy before any network connection was attempted."
        };
    }

    if (
        inspection &&
        telemetry.finalDestinationReached &&
        telemetry.responseMetadataInspected
    ) {
        const status = inspection.statusCode;
        if ((status >= 200 && status < 300) || status === 304) {
            const bodyNote = telemetry.responseBodyStatus === "truncated"
                ? " Response body was truncated at the size limit, which does not reduce metadata inspection confidence."
                : telemetry.responseBodyStatus === "not_read"
                    ? " Response body was not read, while HTTP status and headers were inspected."
                    : "";
            return {
                inspectionConfidence: "HIGH",
                confidenceReason: `Final destination reached and HTTP ${status} metadata was successfully inspected.${bodyNote}`
            };
        }

        if (status === 401 || status === 403 || status === 429) {
            return {
                inspectionConfidence: "LIMITED",
                confidenceReason: `Final destination returned HTTP ${status}, restricting access to the underlying content; metadata inspection alone cannot establish safety.`
            };
        }

        if (status >= 300 && status < 400) {
            return {
                inspectionConfidence: "LIMITED",
                confidenceReason: `Final destination returned an unhandled HTTP ${status} redirect response without completing navigation.`
            };
        }

        return {
            inspectionConfidence: "LIMITED",
            confidenceReason: `Final destination returned HTTP ${status}; error response metadata was inspected, not a normal 2xx page.`
        };
    }

    // No final destination reached
    const anyTlsFailure = telemetry.tlsVerified === false || hopTelemetry.some(h => h.tlsVerified === false);
    if (telemetry.tcpConnected || telemetry.httpResponseReceived || anyTlsFailure) {
        const detail = describeInspectionError(inspectionError);
        return {
            inspectionConfidence: "LIMITED",
            confidenceReason: detail
                ? `Partial transport or redirect evidence was captured before inspection stopped (${detail}).`
                : "Partial transport or redirect evidence was captured before inspection completed."
        };
    }

    const detail = describeInspectionError(inspectionError);
    return {
        inspectionConfidence: "NONE",
        confidenceReason: detail
            ? `No meaningful network connection or HTTP metadata was obtained (${detail}).`
            : "No meaningful network connection or HTTP metadata was obtained."
    };
}

function evaluateSecurityPosture({
    signals,
    redirectAnalysis,
    telemetry,
    inspection,
    hopTelemetry,
    tlsFailed
}) {
    const deductions = [];
    const hasHttpHopContacted = signals.some(s => s.id === "url.http");
    const hasDowngrade = redirectAnalysis.hasDowngrade;
    const anyTlsFailure = tlsFailed || telemetry.tlsVerified === false || hopTelemetry.some(h => h.tlsVerified === false);

    // Rule 1: Any actually contacted HTTP hop, HTTPS-to-HTTP downgrade, or observed TLS verification failure => WEAK.
    if (hasHttpHopContacted || hasDowngrade || anyTlsFailure) {
        const reasons = [];
        if (hasHttpHopContacted) reasons.push("an unencrypted HTTP hop was contacted");
        if (hasDowngrade) reasons.push("an HTTPS-to-HTTP downgrade occurred");
        if (anyTlsFailure) reasons.push("TLS certificate or handshake verification failed");
        return {
            securityPosture: "WEAK",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: `Security posture is WEAK because ${reasons.join(" and ")}.`
        };
    }

    // Rule 2: No destination contacted and no transport evidence => UNKNOWN.
    const anyContactOrTransport =
        telemetry.tcpConnected ||
        telemetry.httpResponseReceived ||
        anyTlsFailure ||
        hopTelemetry.some(h => h.destinationContacted);

    if (!anyContactOrTransport) {
        return {
            securityPosture: "UNKNOWN",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: "Security posture is UNKNOWN because no destination was contacted and no transport evidence was observed."
        };
    }

    const status = inspection?.statusCode ?? null;

    // Rule 3: Final HTTP status 401, 403, or 429 => UNKNOWN.
    if (inspection && telemetry.finalDestinationReached && (status === 401 || status === 403 || status === 429)) {
        return {
            securityPosture: "UNKNOWN",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: `Security posture is UNKNOWN because HTTP ${status} restricted access to the target resource.`
        };
    }

    // Rule 4: Final HTTP status 404, 410, 500 or higher, or unhandled 3xx => NOT_APPLICABLE.
    if (
        inspection &&
        telemetry.finalDestinationReached &&
        (status === 404 || status === 410 || status >= 500 || (status >= 300 && status < 400))
    ) {
        return {
            securityPosture: "NOT_APPLICABLE",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: `Security posture scoring is NOT_APPLICABLE for HTTP ${status} error or unhandled redirect responses.`
        };
    }

    // Rule 5: Mid-chain termination over HTTPS without downgrade or TLS failure => UNKNOWN.
    if (!inspection || !telemetry.finalDestinationReached) {
        return {
            securityPosture: "UNKNOWN",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: "Security posture is UNKNOWN because inspection terminated mid-chain over HTTPS before reaching a final response."
        };
    }

    // Rule 6: HTTPS 304 or successful non-document payload => NOT_APPLICABLE.
    if (
        status === 304 ||
        status === 204 ||
        !isDocumentContentType(inspection.contentType)
    ) {
        return {
            securityPosture: "NOT_APPLICABLE",
            securityPostureScore: null,
            securityPostureDeductions: [],
            postureReason: status === 304 || status === 204
                ? `Document security header scoring is NOT_APPLICABLE for HTTP ${status} responses.`
                : `Document security header scoring is NOT_APPLICABLE for non-document payload (${inspection.contentType || "unspecified content-type"}).`
        };
    }

    // Rule 7: Successfully inspected HTTPS 2xx HTML/document response => calculate header score.
    let score = 100;
    const headers = inspection.securityHeaders || {};

    if (!headers.strictTransportSecurity) {
        score -= 15;
        deductions.push({
            header: "Strict-Transport-Security",
            points: -15,
            reason: "Missing HSTS header (-15)."
        });
    }

    if (!headers.contentSecurityPolicy) {
        score -= 20;
        deductions.push({
            header: "Content-Security-Policy",
            points: -20,
            reason: "Missing Content-Security-Policy header on HTML document (-20)."
        });
    }

    if (!headers.xFrameOptions && !headers.cspHasFrameAncestors) {
        score -= 10;
        deductions.push({
            header: "X-Frame-Options",
            points: -10,
            reason: "Missing X-Frame-Options without equivalent CSP frame-ancestors directive (-10)."
        });
    }

    if (!headers.xContentTypeOptions) {
        score -= 10;
        deductions.push({
            header: "X-Content-Type-Options",
            points: -10,
            reason: "Missing X-Content-Type-Options header (-10)."
        });
    }

    if (!headers.referrerPolicy) {
        score -= 5;
        deductions.push({
            header: "Referrer-Policy",
            points: -5,
            reason: "Missing Referrer-Policy header on HTML document (-5)."
        });
    }

    if (!headers.permissionsPolicy) {
        score -= 5;
        deductions.push({
            header: "Permissions-Policy",
            points: -5,
            reason: "Missing Permissions-Policy header on HTML document (-5)."
        });
    }

    const finalScore = Math.max(0, score);
    let securityPosture;
    if (finalScore >= 85) {
        securityPosture = "STRONG";
    } else if (finalScore >= 55) {
        securityPosture = "MODERATE";
    } else {
        securityPosture = "WEAK";
    }

    return {
        securityPosture,
        securityPostureScore: finalScore,
        securityPostureDeductions: deductions,
        postureReason: deductions.length === 0
            ? `All evaluated browser security headers are present (${finalScore}/100).`
            : `HTTPS HTML document scored ${finalScore}/100 after ${deductions.length} header deduction(s).`
    };
}

function calculateThreatScore(signals, redirectAnalysis) {
    const breakdown = [];
    let nonRedirectPoints = 0;

    for (const signal of signals) {
        if (!signal.points || signal.points <= 0) continue;

        if (signal.id.startsWith("redirect.")) {
            breakdown.push({
                signalId: signal.id,
                category: "redirects",
                points: signal.points,
                reason: signal.message
            });
        } else {
            nonRedirectPoints += signal.points;
            breakdown.push({
                signalId: signal.id,
                category: signal.category || signal.id.split(".")[0],
                points: signal.points,
                reason: signal.message
            });
        }
    }

    const totalRaw = nonRedirectPoints + redirectAnalysis.cappedRedirectScore;
    const threatScore = Math.min(100, Math.max(0, totalRaw));

    return {
        threatScore,
        threatScoreBreakdown: breakdown,
        redirectScoreRaw: redirectAnalysis.rawRedirectScore,
        redirectScoreCapped: redirectAnalysis.cappedRedirectScore,
        redirectCapApplied: redirectAnalysis.redirectCapApplied
    };
}

function classifyThreatRisk(threatScore, inspectionConfidence, policyStatus) {
    if (threatScore >= 80) return "CRITICAL";
    if (threatScore >= 50) return "HIGH";
    if (threatScore >= 25) return "MEDIUM";
    if (inspectionConfidence === "HIGH" && policyStatus === "ALLOWED") {
        return "LOW";
    }
    return "UNKNOWN";
}

function buildExecutiveSummary({
    threatRisk,
    securityPosture,
    inspectionConfidence,
    policyStatus,
    threatScore,
    inspectionError,
    reputationStatus = "not_checked"
}) {
    const repNote =
        reputationStatus === "malicious"
            ? " Confirmed malicious by external threat intelligence."
            : reputationStatus === "unavailable"
                ? " External threat intelligence was partially or fully unavailable."
                : reputationStatus === "clean"
                    ? " External threat intelligence reported no matches (not a guarantee of safety)."
                    : " External reputation was not checked.";

    if (policyStatus === "REJECTED_INPUT") {
        const detail = describeInspectionError(inspectionError);
        return `Input URL was rejected before network inspection (${detail || "invalid input"}). Threat risk is ${threatRisk} (score ${threatScore}/100); no request was sent.`;
    }

    if (policyStatus === "BLOCKED_SSRF") {
        return `Inspection was blocked by SSRF policy before contacting a prohibited destination. Threat risk is ${threatRisk}; confidence is ${inspectionConfidence}.`;
    }

    if (threatRisk === "CRITICAL") {
        return `Critical threat indicators detected (score ${threatScore}/100). Exercise extreme caution.${repNote}`;
    }
    if (threatRisk === "HIGH") {
        return `High threat indicators detected (score ${threatScore}/100). Review URL and redirect evidence carefully before trusting.${repNote}`;
    }
    if (threatRisk === "MEDIUM") {
        return `Moderate threat indicators detected (score ${threatScore}/100). Security posture is ${securityPosture}; review the evidence carefully.${repNote}`;
    }
    if (threatRisk === "LOW") {
        return `Low heuristic threat indicators (score ${threatScore}/100) with ${inspectionConfidence} inspection confidence and ${securityPosture} security posture. LOW does not mean guaranteed safe.${repNote}`;
    }

    const detail = describeInspectionError(inspectionError);
    return detail
        ? `Insufficient evidence to verify threat risk (${detail}). Confidence is ${inspectionConfidence} and security posture is ${securityPosture}; inconclusive inspections must not be treated as safe.`
        : `Insufficient evidence to verify threat risk. Confidence is ${inspectionConfidence} and security posture is ${securityPosture}; inconclusive inspections must not be treated as safe.`;
}

function appendPhase3Signals(signals, { threatIntel, domainAge, htmlAnalysis }) {
    if (threatIntel && threatIntel.status && threatIntel.status !== "not_checked") {
        if (threatIntel.status === "malicious") {
            signals.push({
                id: "reputation.confirmed_malicious",
                severity: "high",
                message: `External threat intelligence (${threatIntel.provider || "provider"}) flagged this URL as malicious.`,
                points: 80,
                category: "reputation",
                evidence: {
                    provider: threatIntel.provider,
                    matches: threatIntel.matches || []
                }
            });
        } else if (threatIntel.status === "suspicious") {
            signals.push({
                id: "reputation.suspicious",
                severity: "high",
                message: `External threat intelligence (${threatIntel.provider || "provider"}) flagged this URL as suspicious.`,
                points: 35,
                category: "reputation",
                evidence: {
                    provider: threatIntel.provider,
                    matches: threatIntel.matches || []
                }
            });
        } else if (threatIntel.status === "unavailable") {
            signals.push({
                id: "reputation.unavailable",
                severity: "warning",
                message: "One or more external threat intelligence providers were unavailable. Unavailability is never treated as clean.",
                points: 0,
                category: "reputation",
                evidence: {
                    checkedProviders: threatIntel.checkedProviders || []
                }
            });
        } else if (threatIntel.status === "clean") {
            signals.push({
                id: "reputation.clean",
                severity: "info",
                message: `External threat intelligence (${threatIntel.provider || "providers"}) returned no known matches.`,
                points: 0,
                category: "reputation",
                evidence: {
                    checkedProviders: threatIntel.checkedProviders || []
                }
            });
        }
    }

    if (domainAge && domainAge.status) {
        if (domainAge.status === "available" && typeof domainAge.ageDays === "number") {
            if (domainAge.ageDays < 30) {
                signals.push({
                    id: "domain.newly_registered",
                    severity: "warning",
                    message: `The registrable domain was registered ${domainAge.ageDays} day(s) ago. Newly registered domains carry higher phishing risk, though age alone does not prove maliciousness.`,
                    points: 10,
                    category: "domain",
                    evidence: {
                        domain: domainAge.domain,
                        ageDays: domainAge.ageDays,
                        registrationDate: domainAge.registrationDate
                    }
                });
            } else if (domainAge.ageDays < 90) {
                signals.push({
                    id: "domain.young_domain",
                    severity: "info",
                    message: `The registrable domain is relatively young (${domainAge.ageDays} days old).`,
                    points: 5,
                    category: "domain",
                    evidence: {
                        domain: domainAge.domain,
                        ageDays: domainAge.ageDays,
                        registrationDate: domainAge.registrationDate
                    }
                });
            }
        } else if (
            domainAge.status !== "not_checked" &&
            domainAge.status !== "not_applicable"
        ) {
            signals.push({
                id: "domain.age_unavailable",
                severity: "info",
                message: `Domain registration age could not be determined (${domainAge.reason || domainAge.status}). Unavailable age is never treated as a safety signal.`,
                points: 0,
                category: "domain",
                evidence: {
                    domain: domainAge.domain,
                    status: domainAge.status
                }
            });
        }
    }

    if (htmlAnalysis && htmlAnalysis.inspected) {
        if (htmlAnalysis.hasCrossOriginForm && htmlAnalysis.passwordFieldCount > 0) {
            signals.push({
                id: "html.cross_origin_password_form",
                severity: "high",
                message: "Static HTML inspection detected a password input field submitting to a cross-origin domain.",
                points: 25,
                category: "html",
                evidence: {
                    passwordFieldCount: htmlAnalysis.passwordFieldCount,
                    formActions: htmlAnalysis.formActions || []
                }
            });
        } else if (htmlAnalysis.hasCrossOriginForm) {
            signals.push({
                id: "html.cross_origin_form",
                severity: "warning",
                message: "Static HTML inspection detected a form submitting to a different registrable domain.",
                points: 10,
                category: "html",
                evidence: {
                    formActions: htmlAnalysis.formActions || []
                }
            });
        } else if (htmlAnalysis.passwordFieldCount > 0) {
            signals.push({
                id: "html.password_field",
                severity: "info",
                message: `Static HTML inspection detected ${htmlAnalysis.passwordFieldCount} password input field(s).`,
                points: 0,
                category: "html",
                evidence: {
                    passwordFieldCount: htmlAnalysis.passwordFieldCount
                }
            });
        }

        if (htmlAnalysis.hasInsecureFormAction) {
            signals.push({
                id: "html.insecure_form_action",
                severity: "warning",
                message: "Static HTML inspection detected an HTTPS page submitting a form over unencrypted HTTP.",
                points: 15,
                category: "html",
                evidence: { formActions: htmlAnalysis.formActions || [] }
            });
        }

        if (htmlAnalysis.hasSuspiciousFormScheme) {
            signals.push({
                id: "html.suspicious_form_action",
                severity: "high",
                message: "Static HTML inspection detected a form with a javascript: or data: action URI.",
                points: 20,
                category: "html",
                evidence: { formActions: htmlAnalysis.formActions || [] }
            });
        }

        if (htmlAnalysis.hasExternalMetaRefresh) {
            signals.push({
                id: "html.meta_refresh",
                severity: "warning",
                message: "Static HTML inspection detected a <meta http-equiv=\"refresh\"> redirect to an external domain.",
                points: 15,
                category: "html",
                evidence: { metaRefreshes: htmlAnalysis.metaRefreshes || [] }
            });
        }

        if (htmlAnalysis.hasHiddenIframe || htmlAnalysis.hasObfuscatedScript) {
            signals.push({
                id: "html.suspicious_patterns",
                severity: "warning",
                message: "Static HTML inspection detected hidden iframe or obfuscated script patterns.",
                points: 15,
                category: "html",
                evidence: {
                    hasHiddenIframe: Boolean(htmlAnalysis.hasHiddenIframe),
                    hasObfuscatedScript: Boolean(htmlAnalysis.hasObfuscatedScript)
                }
            });
        }
    }
}

function generateRiskReport(
    inputUrl,
    inspection = null,
    inspectionError = null,
    context = {}
) {
    const partial = inspectionError?.partialInspection ?? null;
    const result = inspection ?? partial;
    const hopTelemetry = result?.hopTelemetry ?? [];
    const threatIntel = context?.threatIntel ?? null;
    const domainAge = context?.domainAge ?? result?.domainAge ?? null;
    const htmlAnalysis = context?.htmlAnalysis ?? result?.htmlAnalysis ?? null;

    const { signals, redirectAnalysis, tlsFailed } = analyzeUrlDetailed(
        inputUrl,
        inspection,
        inspectionError
    );

    appendPhase3Signals(signals, { threatIntel, domainAge, htmlAnalysis });

    // Emit HTTP security header observation signal for posture visibility (0 threat points)
    if (
        inspection &&
        inspection.securityHeaders &&
        isDocumentContentType(inspection.contentType)
    ) {
        const headers = inspection.securityHeaders;
        const missing = [];
        if (!headers.strictTransportSecurity) missing.push("strictTransportSecurity");
        if (!headers.contentSecurityPolicy) missing.push("contentSecurityPolicy");
        if (!headers.xFrameOptions && !headers.cspHasFrameAncestors) missing.push("xFrameOptions");
        if (!headers.xContentTypeOptions) missing.push("xContentTypeOptions");
        if (!headers.referrerPolicy) missing.push("referrerPolicy");
        if (!headers.permissionsPolicy) missing.push("permissionsPolicy");

        if (missing.length > 0) {
            signals.push({
                id: "http.missing_security_header",
                severity: "warning",
                message: "One or more browser security-hardening headers were absent. This affects security posture, not threat risk.",
                points: 0,
                category: "http",
                evidence: {
                    absentHeaders: missing,
                    cspHasFrameAncestors: Boolean(headers.cspHasFrameAncestors)
                }
            });
        }
    }

    const telemetry = resolveTelemetry(inspection, partial, hopTelemetry, inspectionError);
    const { policyStatus, policyExplanation } = classifyPolicy(inspection, inspectionError, hopTelemetry);
    const { inspectionConfidence, confidenceReason } = classifyConfidence({
        policyStatus,
        telemetry,
        inspection,
        inspectionError,
        hopTelemetry
    });

    const postureResult = evaluateSecurityPosture({
        signals,
        redirectAnalysis,
        telemetry,
        inspection,
        hopTelemetry,
        tlsFailed
    });

    const scoring = calculateThreatScore(signals, redirectAnalysis);
    const threatRisk = classifyThreatRisk(
        scoring.threatScore,
        inspectionConfidence,
        policyStatus
    );

    const reasons = signals
        .filter(
            signal =>
                signal.severity === "high" ||
                signal.severity === "warning"
        )
        .map(signal => signal.message);

    const reputation = threatIntel
        ? {
            status: threatIntel.status || "not_checked",
            provider: threatIntel.provider ?? null,
            checkedProviders: threatIntel.checkedProviders || [],
            matches: threatIntel.matches || [],
            checkedAt: threatIntel.checkedAt ?? null
        }
        : {
            status: "not_checked",
            provider: null,
            checkedProviders: [],
            matches: [],
            checkedAt: null
        };

    const summary = buildExecutiveSummary({
        threatRisk,
        securityPosture: postureResult.securityPosture,
        inspectionConfidence,
        policyStatus,
        threatScore: scoring.threatScore,
        inspectionError,
        reputationStatus: reputation.status
    });

    const sanitizedHopTelemetry = hopTelemetry.map(hop => ({
        ...hop,
        requestedUrl: safeUrl(hop.requestedUrl) ?? hop.requestedUrl,
        normalizedUrl: safeUrl(hop.normalizedUrl) ?? hop.normalizedUrl,
        locationTarget: hop.locationTarget ? (safeUrl(hop.locationTarget) ?? hop.locationTarget) : null
    }));

    return {
        schemaVersion: 2,
        url: safeUrl(inputUrl),

        assessment: {
            threatRisk,
            securityPosture: postureResult.securityPosture,
            inspectionConfidence,
            policyStatus,
            threatScore: scoring.threatScore,
            threatScoreBreakdown: scoring.threatScoreBreakdown,
            redirectScoreRaw: scoring.redirectScoreRaw,
            redirectScoreCapped: scoring.redirectScoreCapped,
            redirectCapApplied: scoring.redirectCapApplied,
            securityPostureScore: postureResult.securityPostureScore,
            securityPostureDeductions: postureResult.securityPostureDeductions,
            postureReason: postureResult.postureReason,
            confidenceReason,
            policyExplanation,
            summary,
            reasons
        },

        signals: {
            url: signals.filter(signal => signal.id.startsWith("url.")),
            redirects: signals.filter(signal => signal.id.startsWith("redirect.")),
            tls: signals.filter(signal => signal.id.startsWith("tls.")),
            http: signals.filter(
                signal =>
                    signal.id.startsWith("http.") ||
                    signal.id.startsWith("inspection.")
            ),
            reputation: signals.filter(signal => signal.id.startsWith("reputation.")),
            domain: signals.filter(signal => signal.id.startsWith("domain.")),
            html: signals.filter(signal => signal.id.startsWith("html."))
        },

        inspection: {
            originalUrl: safeUrl(result?.originalUrl ?? inputUrl),
            finalUrl: safeUrl(result?.finalUrl ?? null),
            httpStatus: result?.statusCode ?? null,
            contentType: result?.contentType ?? null,
            responseBytes: result?.responseBytes ?? null,
            bodyTruncated: Boolean(result?.bodyTruncated),
            responseBodyStatus: telemetry.responseBodyStatus,
            redirectCount: result?.redirectCount ?? 0,

            redirectChain: (result?.redirectChain ?? []).map(redirect => ({
                statusCode: redirect.statusCode,
                from: safeUrl(redirect.from),
                to: safeUrl(redirect.to)
            })),

            hopTelemetry: sanitizedHopTelemetry,
            redirectTransitions: redirectAnalysis.transitions,
            redirectTransitionCounts: redirectAnalysis.counts,
            telemetry,

            securityHeaders: result?.securityHeaders ?? null,
            domainAge,
            htmlAnalysis
        },

        reputation,

        limitations: [
            reputation.status === "not_checked"
                ? "External threat reputation was not checked (status: not_checked)."
                : reputation.status === "unavailable"
                    ? "One or more external threat reputation providers were unavailable; unavailability never implies safety."
                    : `External threat reputation status: ${reputation.status}${reputation.provider ? ` (${reputation.provider})` : ""}.`,
            "Rule-based URL, redirect, HTML, and header checks cannot detect every phishing or malware site.",
            "A LOW threat risk rating is not a guarantee that a website is safe.",
            "A phishing website can have valid HTTPS and STRONG security headers; conversely, a legitimate site can have WEAK security posture."
        ]
    };
}

export {
    evaluateSecurityPosture,
    calculateThreatScore,
    classifyThreatRisk,
    classifyConfidence,
    classifyPolicy,
    isDocumentContentType
};
export default generateRiskReport;
