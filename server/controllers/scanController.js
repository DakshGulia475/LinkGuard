import Scan from "../models/scan.js";
import logger from "../utils/logger.js";
import {
    isValidV2Scan,
    formatV2ScanSummary,
    formatV2ScanResponse
} from "../utils/validateV2Scan.js";

const ALLOWED_THREAT_RISKS = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"];
const ALLOWED_SECURITY_POSTURES = ["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"];
const ALLOWED_CONFIDENCES = ["HIGH", "LIMITED", "NONE"];
const ALLOWED_POLICY_STATUSES = ["ALLOWED", "BLOCKED_SSRF", "REJECTED_INPUT"];
const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;

function escapeRegex(string) {
    return string.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

async function getScans(req, res, dependencies = {}) {
    const ScanModel = dependencies.Scan ?? Scan;
    const userId = req.user?.id;

    if (!userId) {
        return res.status(401).json({
            message: "Authorization token missing or invalid"
        });
    }

    let page = 1;
    if (req.query.page !== undefined) {
        const parsedPage = Number(req.query.page);
        if (!Number.isInteger(parsedPage) || parsedPage < 1) {
            return res.status(400).json({
                message: "Invalid page parameter: must be a positive integer"
            });
        }
        page = parsedPage;
    }

    let limit = 10;
    if (req.query.limit !== undefined) {
        const parsedLimit = Number(req.query.limit);
        if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
            return res.status(400).json({
                message: "Invalid limit parameter: must be an integer between 1 and 100"
            });
        }
        limit = parsedLimit;
    }

    let threatRisk = null;
    if (req.query.threatRisk !== undefined) {
        if (
            typeof req.query.threatRisk !== "string" ||
            !ALLOWED_THREAT_RISKS.includes(req.query.threatRisk.toUpperCase())
        ) {
            return res.status(400).json({
                message: `Invalid threatRisk filter. Allowed values: ${ALLOWED_THREAT_RISKS.join(", ")}`
            });
        }
        threatRisk = req.query.threatRisk.toUpperCase();
    }

    let securityPosture = null;
    if (req.query.securityPosture !== undefined) {
        if (
            typeof req.query.securityPosture !== "string" ||
            !ALLOWED_SECURITY_POSTURES.includes(req.query.securityPosture.toUpperCase())
        ) {
            return res.status(400).json({
                message: `Invalid securityPosture filter. Allowed values: ${ALLOWED_SECURITY_POSTURES.join(", ")}`
            });
        }
        securityPosture = req.query.securityPosture.toUpperCase();
    }

    let inspectionConfidence = null;
    if (req.query.inspectionConfidence !== undefined) {
        if (
            typeof req.query.inspectionConfidence !== "string" ||
            !ALLOWED_CONFIDENCES.includes(req.query.inspectionConfidence.toUpperCase())
        ) {
            return res.status(400).json({
                message: `Invalid inspectionConfidence filter. Allowed values: ${ALLOWED_CONFIDENCES.join(", ")}`
            });
        }
        inspectionConfidence = req.query.inspectionConfidence.toUpperCase();
    }

    let policyStatus = null;
    if (req.query.policyStatus !== undefined) {
        if (
            typeof req.query.policyStatus !== "string" ||
            !ALLOWED_POLICY_STATUSES.includes(req.query.policyStatus.toUpperCase())
        ) {
            return res.status(400).json({
                message: `Invalid policyStatus filter. Allowed values: ${ALLOWED_POLICY_STATUSES.join(", ")}`
            });
        }
        policyStatus = req.query.policyStatus.toUpperCase();
    }

    let search = null;
    if (req.query.search !== undefined) {
        if (typeof req.query.search !== "string") {
            return res.status(400).json({
                message: "Invalid search parameter: must be a string"
            });
        }
        const trimmed = req.query.search.trim();
        if (trimmed.length > 200) {
            return res.status(400).json({
                message: "Search query exceeds maximum length of 200 characters"
            });
        }
        if (trimmed.length > 0) {
            search = trimmed;
        }
    }

    // Enforce V2-only records at query level so legacy V1 documents are never returned or adapted
    const filter = {
        userId,
        schemaVersion: 2,
        "assessment.threatRisk": threatRisk || { $in: ALLOWED_THREAT_RISKS },
        "assessment.securityPosture": securityPosture || { $in: ALLOWED_SECURITY_POSTURES },
        "assessment.inspectionConfidence": inspectionConfidence || { $in: ALLOWED_CONFIDENCES },
        "assessment.policyStatus": policyStatus || { $in: ALLOWED_POLICY_STATUSES }
    };

    if (search) {
        filter.url = { $regex: escapeRegex(search), $options: "i" };
    }

    try {
        const skip = (page - 1) * limit;

        const [total, docs] = await Promise.all([
            ScanModel.countDocuments(filter),
            ScanModel.find(filter)
                .select("_id schemaVersion url assessment reputation createdAt updatedAt")
                .sort({ createdAt: -1 })
                .skip(skip)
                .limit(limit)
                .lean()
        ]);

        const totalPages = Math.ceil(total / limit) || (total === 0 ? 0 : 1);
        const scans = docs.filter(isValidV2Scan).map(formatV2ScanSummary);

        return res.status(200).json({
            scans,
            pagination: {
                total,
                page,
                limit,
                totalPages,
                hasNextPage: page < totalPages,
                hasPrevPage: page > 1
            }
        });
    } catch (error) {
        logger.error({ err: error.message }, "Error retrieving scan history");
        return res.status(500).json({
            message: "Failed to retrieve scan history"
        });
    }
}

async function getScanById(req, res, dependencies = {}) {
    const ScanModel = dependencies.Scan ?? Scan;
    const userId = req.user?.id;
    const { id } = req.params;

    if (!userId) {
        return res.status(401).json({
            message: "Authorization token missing or invalid"
        });
    }

    if (!id || !OBJECT_ID_REGEX.test(id)) {
        return res.status(400).json({
            message: "Invalid scan ID format"
        });
    }

    try {
        const scan = await ScanModel.findOne({ _id: id, userId }).lean();

        if (!scan) {
            return res.status(404).json({
                message: "Scan report not found"
            });
        }

        if (!isValidV2Scan(scan)) {
            return res.status(422).json({
                message: "Scan record does not satisfy the Risk Classification V2 schema"
            });
        }

        return res.status(200).json(formatV2ScanResponse(scan));
    } catch (error) {
        logger.error({ err: error.message }, "Error retrieving scan by ID");
        return res.status(500).json({
            message: "Failed to retrieve scan report"
        });
    }
}

async function deleteScan(req, res, dependencies = {}) {
    const ScanModel = dependencies.Scan ?? Scan;
    const userId = req.user?.id;
    const { id } = req.params;

    if (!userId) {
        return res.status(401).json({
            message: "Authorization token missing or invalid"
        });
    }

    if (!id || !OBJECT_ID_REGEX.test(id)) {
        return res.status(400).json({
            message: "Invalid scan ID format"
        });
    }

    try {
        const deleted = await ScanModel.findOneAndDelete({ _id: id, userId });

        if (!deleted) {
            return res.status(404).json({
                message: "Scan report not found"
            });
        }

        return res.status(200).json({
            message: "Scan report deleted successfully",
            id
        });
    } catch (error) {
        logger.error({ err: error.message }, "Error deleting scan");
        return res.status(500).json({
            message: "Failed to delete scan report"
        });
    }
}

export { getScans, getScanById, deleteScan };
