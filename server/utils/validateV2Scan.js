const VALID_THREAT_RISKS = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]);
const VALID_SECURITY_POSTURES = new Set(["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"]);
const VALID_CONFIDENCES = new Set(["HIGH", "LIMITED", "NONE"]);
const VALID_POLICY_STATUSES = new Set(["ALLOWED", "BLOCKED_SSRF", "REJECTED_INPUT"]);

export function isValidV2Scan(scan) {
    if (!scan || scan.schemaVersion !== 2 || !scan.assessment) {
        return false;
    }

    const a = scan.assessment;
    return (
        VALID_THREAT_RISKS.has(a.threatRisk) &&
        VALID_SECURITY_POSTURES.has(a.securityPosture) &&
        VALID_CONFIDENCES.has(a.inspectionConfidence) &&
        VALID_POLICY_STATUSES.has(a.policyStatus) &&
        typeof a.threatScore === "number" &&
        Number.isFinite(a.threatScore)
    );
}

export function formatV2ScanSummary(scan) {
    return {
        id: scan._id ? scan._id.toString() : scan.id,
        schemaVersion: 2,
        url: scan.url,
        assessment: scan.assessment,
        reputation: scan.reputation || { status: "not_checked", provider: null },
        createdAt: scan.createdAt,
        updatedAt: scan.updatedAt
    };
}

export function formatV2ScanResponse(scan) {
    return {
        id: scan._id ? scan._id.toString() : scan.id,
        schemaVersion: 2,
        url: scan.url,
        assessment: scan.assessment,
        signals: {
            url: scan.signals?.url || [],
            redirects: scan.signals?.redirects || [],
            tls: scan.signals?.tls || [],
            http: scan.signals?.http || [],
            reputation: scan.signals?.reputation || [],
            domain: scan.signals?.domain || [],
            html: scan.signals?.html || []
        },
        inspection: {
            originalUrl: scan.inspection?.originalUrl ?? scan.url,
            finalUrl: scan.inspection?.finalUrl ?? null,
            httpStatus: scan.inspection?.httpStatus ?? null,
            contentType: scan.inspection?.contentType ?? null,
            responseBytes: scan.inspection?.responseBytes ?? null,
            bodyTruncated: Boolean(scan.inspection?.bodyTruncated),
            responseBodyStatus: scan.inspection?.responseBodyStatus ?? "not_read",
            redirectCount: scan.inspection?.redirectCount ?? 0,
            redirectChain: scan.inspection?.redirectChain || [],
            hopTelemetry: scan.inspection?.hopTelemetry || [],
            redirectTransitions: scan.inspection?.redirectTransitions || [],
            redirectTransitionCounts: scan.inspection?.redirectTransitionCounts || null,
            telemetry: scan.inspection?.telemetry || null,
            securityHeaders: scan.inspection?.securityHeaders ?? null,
            domainAge: scan.inspection?.domainAge ?? null,
            htmlAnalysis: scan.inspection?.htmlAnalysis ?? null
        },
        reputation: scan.reputation || { status: "not_checked", provider: null },
        limitations: scan.limitations || [],
        createdAt: scan.createdAt,
        updatedAt: scan.updatedAt
    };
}
