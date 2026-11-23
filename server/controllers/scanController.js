import Scan from "../models/scan.js";

const ALLOWED_RISK_LEVELS = ["low", "medium", "high", "inconclusive"];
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

    let riskLevel = null;
    if (req.query.riskLevel !== undefined) {
        if (
            typeof req.query.riskLevel !== "string" ||
            !ALLOWED_RISK_LEVELS.includes(req.query.riskLevel.toLowerCase())
        ) {
            return res.status(400).json({
                message: `Invalid riskLevel filter. Allowed values: ${ALLOWED_RISK_LEVELS.join(", ")}`
            });
        }
        riskLevel = req.query.riskLevel.toLowerCase();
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

    const filter = { userId };

    if (riskLevel) {
        filter["assessment.riskLevel"] = riskLevel;
    }

    if (search) {
        filter.url = { $regex: escapeRegex(search), $options: "i" };
    }

    try {
        const skip = (page - 1) * limit;

        const [total, docs] = await Promise.all([
            ScanModel.countDocuments(filter),
            ScanModel.find(filter)
                .select("_id url assessment createdAt updatedAt")
                .sort({ createdAt: -1 })
                .skip(skip)
                .limit(limit)
                .lean()
        ]);

        const totalPages = Math.ceil(total / limit) || (total === 0 ? 0 : 1);

        const scans = docs.map((doc) => ({
            id: doc._id.toString(),
            url: doc.url,
            assessment: doc.assessment,
            createdAt: doc.createdAt,
            updatedAt: doc.updatedAt
        }));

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
        console.error("Error retrieving scan history:", error.message);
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

        return res.status(200).json({
            id: scan._id.toString(),
            url: scan.url,
            assessment: scan.assessment,
            signals: scan.signals,
            inspection: scan.inspection,
            reputation: scan.reputation,
            limitations: scan.limitations,
            createdAt: scan.createdAt,
            updatedAt: scan.updatedAt
        });
    } catch (error) {
        console.error("Error retrieving scan by ID:", error.message);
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
        console.error("Error deleting scan:", error.message);
        return res.status(500).json({
            message: "Failed to delete scan report"
        });
    }
}

export { getScans, getScanById, deleteScan };
