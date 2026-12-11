import { validateInputUrl } from "../utils/validateurl.js";
import inspectUrl from "../utils/inspectUrl.js";
import generateRiskReport from "../utils/generateRiskReport.js";
import { safeUrl } from "../utils/analyzeUrl.js";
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
            console.error("Dev risk fixture failed:", error.message);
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

    let report;
    try {
        const inspection = await inspect(rawUrl);
        report = generateReport(rawUrl, inspection);
    } catch (error) {
        const errorCode = error?.code || "INSPECTION_FAILED";
        const errorMessage = error?.message || "Inspection failed";

        console.error("URL inspection failed:", {
            url: safeUrl(rawUrl) ?? "[invalid-url]",
            code: errorCode,
            causeCode: error?.causeCode || null,
            message: errorMessage
        });

        const reportError = error?.code
            ? error
            : Object.assign(new Error(errorMessage), {
                code: "INSPECTION_FAILED"
            });

        report = generateReport(rawUrl, null, reportError);
    }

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
        console.error("Scan persistence failed:", dbError.message);
        return res.status(500).json({
            message: "Failed to persist scan report"
        });
    }
}

export { checkUrl };
