import validateurl from "../utils/validateurl.js";
import inspectUrl from "../utils/inspectUrl.js";
import generateRiskReport from "../utils/generateRiskReport.js";
import { safeUrl } from "../utils/analyzeUrl.js";
import Scan from "../models/scan.js";

async function checkUrl(req, res, dependencies = {}) {
    const url = req.body?.url;

    if (!validateurl(url)) {
        return res.status(400).json({
            valid: false,
            message: "A valid absolute HTTP or HTTPS URL is required."
        });
    }

    const userId = req.user?.id;
    if (!userId) {
        return res.status(401).json({
            message: "Authorization token missing or invalid"
        });
    }

    const inspect = dependencies.inspectUrl ?? inspectUrl;
    const generateReport = dependencies.generateRiskReport ?? generateRiskReport;
    const ScanModel = dependencies.Scan ?? Scan;

    let report;
    try {
        const inspection = await inspect(url);
        report = generateReport(url, inspection);
    } catch (error) {
        const errorCode = error?.code || "INSPECTION_FAILED";
        const errorMessage = error?.message || "Inspection failed";

        console.error("URL inspection failed:", {
            url: safeUrl(url) ?? "[invalid-url]",
            code: errorCode,
            causeCode: error?.causeCode || null,
            message: errorMessage
        });

        const reportError = error?.code
            ? error
            : Object.assign(new Error(errorMessage), {
                code: "INSPECTION_FAILED"
            });

        report = generateReport(url, null, reportError);
    }

    try {
        const savedScan = await ScanModel.create({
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
