import { validateInputUrl } from "../utils/validateurl.js";
import inspectUrl from "../utils/inspectUrl.js";
import generateRiskReport from "../utils/generateRiskReport.js";
import { safeUrl } from "../utils/analyzeUrl.js";
import { checkThreatIntelligence, checkThreatIntelligenceChain } from "../utils/threatIntel.js";
import { lookupDomainAge } from "../utils/rdapLookup.js";
import logger, { sanitizeUrlForLog } from "../utils/logger.js";
import {
    isDevFixtureEnabled,
    isDevFixtureUrl,
    runDevHighRiskFixture
} from "../utils/devRiskFixture.js";
import Scan from "../models/scan.js";

async function checkUrl(req, res, dependencies = {}) {
    const rawUrl = req.body?.url;
    const generateReport = dependencies.generateRiskReport ?? generateRiskReport;
    const inspect = dependencies.inspectUrl ?? inspectUrl;
    const ScanModel = dependencies.Scan ?? Scan;
    const runDevFixture = dependencies.runDevHighRiskFixture ?? runDevHighRiskFixture;
    const checkThreatIntel = dependencies.checkThreatIntelligence ?? checkThreatIntelligence;
    const checkDomainAge = dependencies.lookupDomainAge ?? lookupDomainAge;

    // Dedicated development-only fixture integration path (disabled in production,
    // strictly gated to the single allowlisted fixture URL, never weakens SSRF/input validation).
    if (isDevFixtureEnabled() && isDevFixtureUrl(rawUrl)) {
        const userId = req.user?.id;
        if (!userId) {
            return res.status(401).json({
                message: "Authorization token missing or invalid"
            });
        }

        try {
            const report = await runDevFixture(rawUrl);
            const savedScan = await ScanModel.create({
                schemaVersion: report.schemaVersion ?? 2,
                userId,
                url: report.url,
                assessment: report.assessment,
                signals: report.signals,
                inspection: report.inspection,
                reputation: report.reputation,
                limitations: report.limitations
            });

            return res.status(200).json({
                id: savedScan._id.toString(),
                ...report
            });
        } catch (error) {
            logger.error({ err: error.message }, "Dev risk fixture failed");
            return res.status(500).json({
                message: "Development risk fixture failed"
            });
        }
    }

    const validation = validateInputUrl(rawUrl);

    if (!validation.valid) {
        const rejectionError = Object.assign(
            new Error(validation.reason),
            { code: validation.code || "URL_INVALID" }
        );
        const rejectedReport = generateReport(
            typeof rawUrl === "string" ? rawUrl : "",
            null,
            rejectionError
        );

        // Never make a network request and never persist rejected input as an ordinary scan.
        return res.status(400).json({
            valid: false,
            message: validation.reason,
            ...rejectedReport
        });
    }

    const userId = req.user?.id;
    if (!userId) {
        return res.status(401).json({
            message: "Authorization token missing or invalid"
        });
    }

    let inspection = null;
    let reportError = null;

    try {
        inspection = await inspect(rawUrl);
    } catch (error) {
        const errorCode = error?.code || "INSPECTION_FAILED";
        const errorMessage = error?.message || "Inspection failed";

        logger.warn({
            url: sanitizeUrlForLog(rawUrl),
            code: errorCode,
            causeCode: error?.causeCode || null,
            message: errorMessage
        }, "URL inspection failed");

        reportError = error?.code
            ? error
            : Object.assign(new Error(errorMessage), {
                code: "INSPECTION_FAILED"
            });
    }

    let threatIntel = null;
    let domainAge = null;
    const isRejectedOrBlocked =
        reportError?.code === "URL_INVALID" ||
        reportError?.code === "URL_CREDENTIALS_REJECTED" ||
        reportError?.code === "HOSTNAME_INVALID" ||
        reportError?.code === "DESTINATION_PROHIBITED";

    // Run threat intelligence and RDAP in live controller flow (or when explicitly injected in tests)
    const shouldEnrich =
        !isRejectedOrBlocked &&
        ((process.env.NODE_ENV !== "test" && !dependencies.inspectUrl) ||
            Boolean(dependencies.checkThreatIntelligence || dependencies.lookupDomainAge));

    if (!isRejectedOrBlocked && shouldEnrich) {
        const hopUrls = (inspection?.redirectChain || []).flatMap((h) => [h?.from, h?.to]);
        const candidateUrls = [safeUrl(rawUrl) || rawUrl, ...hopUrls, inspection?.finalUrl].filter(Boolean);
        const targetForRdap = inspection?.finalUrl || safeUrl(rawUrl) || rawUrl;
        const [tiResult, rdapResult] = await Promise.allSettled([
            checkThreatIntelligenceChain(candidateUrls, { checker: checkThreatIntel }),
            checkDomainAge(targetForRdap)
        ]);
        threatIntel = tiResult.status === "fulfilled" ? tiResult.value : null;
        domainAge = rdapResult.status === "fulfilled" ? rdapResult.value : null;
    }

    const report = generateReport(rawUrl, inspection, reportError, {
        threatIntel,
        domainAge
    });

    // If late syntax/input rejection occurred without contacting any target, do not persist as ordinary scan.
    if (report.assessment?.policyStatus === "REJECTED_INPUT") {
        return res.status(400).json({
            valid: false,
            message: report.assessment.policyExplanation || "Invalid input URL",
            ...report
        });
    }

    try {
        const savedScan = await ScanModel.create({
            schemaVersion: report.schemaVersion ?? 2,
            userId,
            url: report.url,
            assessment: report.assessment,
            signals: report.signals,
            inspection: report.inspection,
            reputation: report.reputation,
            limitations: report.limitations
        });

        return res.status(200).json({
            id: savedScan._id.toString(),
            ...report
        });
    } catch (dbError) {
        logger.error({ err: dbError.message }, "Scan persistence failed");
        return res.status(500).json({
            message: "Failed to persist scan report"
        });
    }
}

export { checkUrl };
