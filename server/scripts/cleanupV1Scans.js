import dotenv from "dotenv";
import mongoose from "mongoose";

dotenv.config();

const V1_CLEANUP_FILTER = {
    $or: [
        { schemaVersion: { $exists: false } },
        { schemaVersion: { $ne: 2 } },
        { "assessment.threatRisk": { $nin: ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] } },
        { "assessment.securityPosture": { $nin: ["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"] } },
        { "assessment.inspectionConfidence": { $nin: ["HIGH", "LIMITED", "NONE"] } },
        { "assessment.policyStatus": { $nin: ["ALLOWED", "BLOCKED_SSRF", "REJECTED_INPUT"] } },
        { "assessment.threatScore": { $exists: false } },
        { "assessment.threatScore": { $not: { $type: "number" } } }
    ]
};

const VALID_V2_FILTER = {
    schemaVersion: 2,
    "assessment.threatRisk": { $in: ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] },
    "assessment.securityPosture": { $in: ["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"] },
    "assessment.inspectionConfidence": { $in: ["HIGH", "LIMITED", "NONE"] },
    "assessment.policyStatus": { $in: ["ALLOWED", "BLOCKED_SSRF", "REJECTED_INPUT"] },
    "assessment.threatScore": { $gte: 0, $lte: 100 }
};

async function main() {
    const confirmDelete = process.argv.includes("--confirm-delete-v1");

    if (!process.env.MONGODB_URI) {
        console.error("MONGODB_URI is not set.");
        process.exit(1);
    }

    await mongoose.connect(process.env.MONGODB_URI);

    try {
        const col = mongoose.connection.db.collection("scans");
        const [totalCount, v2Count, v1Count] = await Promise.all([
            col.countDocuments({}),
            col.countDocuments(VALID_V2_FILTER),
            col.countDocuments(V1_CLEANUP_FILTER)
        ]);

        console.log(JSON.stringify({ totalCount, validV2Count: v2Count, legacyV1Count: v1Count }, null, 2));

        if (!confirmDelete) {
            console.log("Dry run complete. No records were deleted. Pass --confirm-delete-v1 to permanently delete legacy V1 records.");
            return;
        }

        if (v1Count === 0) {
            console.log("No legacy V1 records found to delete.");
            return;
        }

        const result = await col.deleteMany(V1_CLEANUP_FILTER);
        const remainingTotal = await col.countDocuments({});
        const remainingV2 = await col.countDocuments(VALID_V2_FILTER);

        console.log(
            JSON.stringify(
                {
                    deletedCount: result.deletedCount,
                    remainingTotal,
                    remainingValidV2: remainingV2
                },
                null,
                2
            )
        );
    } finally {
        await mongoose.disconnect();
    }
}

main().catch((err) => {
    console.error("Cleanup failed:", err.message);
    process.exit(1);
});
