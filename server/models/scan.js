import mongoose from "mongoose";

function stripCredentials(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return rawUrl;
    try {
        const u = new URL(rawUrl);
        u.username = "";
        u.password = "";
        u.hash = "";
        return u.href;
    } catch {
        return rawUrl;
    }
}

const signalSchema = new mongoose.Schema(
    {
        id: {
            type: String,
            required: true,
            trim: true
        },
        severity: {
            type: String,
            required: true,
            enum: ["info", "warning", "high"]
        },
        message: {
            type: String,
            required: true,
            trim: true
        },
        points: {
            type: Number,
            default: 0
        },
        category: {
            type: String,
            default: null
        },
        evidence: {
            type: mongoose.Schema.Types.Mixed,
            default: {}
        }
    },
    { _id: false }
);

const redirectHopSchema = new mongoose.Schema(
    {
        statusCode: {
            type: Number,
            required: true
        },
        from: {
            type: String,
            required: true,
            set: stripCredentials
        },
        to: {
            type: String,
            required: true,
            set: stripCredentials
        }
    },
    { _id: false }
);

const inspectionSchema = new mongoose.Schema(
    {
        originalUrl: {
            type: String,
            required: true,
            set: stripCredentials
        },
        finalUrl: {
            type: String,
            default: null,
            set: stripCredentials
        },
        httpStatus: {
            type: Number,
            default: null
        },
        contentType: {
            type: String,
            default: null
        },
        responseBytes: {
            type: Number,
            default: null
        },
        bodyTruncated: {
            type: Boolean,
            default: false
        },
        responseBodyStatus: {
            type: String,
            enum: ["full", "truncated", "not_read"],
            default: "not_read"
        },
        redirectCount: {
            type: Number,
            default: 0
        },
        redirectChain: {
            type: [redirectHopSchema],
            default: []
        },
        hopTelemetry: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        redirectTransitions: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        redirectTransitionCounts: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        },
        telemetry: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        },
        securityHeaders: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        },
        domainAge: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        },
        htmlAnalysis: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        }
    },
    { _id: false }
);

const assessmentSchema = new mongoose.Schema(
    {
        threatRisk: {
            type: String,
            required: true,
            enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
        },
        securityPosture: {
            type: String,
            required: true,
            enum: ["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"]
        },
        inspectionConfidence: {
            type: String,
            required: true,
            enum: ["HIGH", "LIMITED", "NONE"]
        },
        policyStatus: {
            type: String,
            required: true,
            enum: ["ALLOWED", "BLOCKED_SSRF", "REJECTED_INPUT"]
        },
        threatScore: {
            type: Number,
            required: true,
            min: 0,
            max: 100
        },
        threatScoreBreakdown: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        redirectScoreRaw: {
            type: Number,
            default: 0
        },
        redirectScoreCapped: {
            type: Number,
            default: 0
        },
        redirectCapApplied: {
            type: Boolean,
            default: false
        },
        securityPostureScore: {
            type: Number,
            min: 0,
            max: 100,
            default: null
        },
        securityPostureDeductions: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        postureReason: {
            type: String,
            default: ""
        },
        confidenceReason: {
            type: String,
            default: ""
        },
        policyExplanation: {
            type: String,
            default: ""
        },
        summary: {
            type: String,
            required: true,
            maxlength: 1000
        },
        reasons: {
            type: [String],
            default: []
        }
    },
    { _id: false }
);

const reputationSchema = new mongoose.Schema(
    {
        status: {
            type: String,
            default: "not_checked"
        },
        provider: {
            type: String,
            default: null
        },
        checkedProviders: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        matches: {
            type: [mongoose.Schema.Types.Mixed],
            default: []
        },
        checkedAt: {
            type: String,
            default: null
        }
    },
    { _id: false }
);

const scanSchema = new mongoose.Schema(
    {
        schemaVersion: {
            type: Number,
            required: true,
            default: 2,
            enum: [2]
        },
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: true
        },
        url: {
            type: String,
            required: true,
            trim: true,
            maxlength: 2048,
            set: stripCredentials
        },
        assessment: {
            type: assessmentSchema,
            required: true
        },
        signals: {
            url: { type: [signalSchema], default: [] },
            redirects: { type: [signalSchema], default: [] },
            tls: { type: [signalSchema], default: [] },
            http: { type: [signalSchema], default: [] },
            reputation: { type: [signalSchema], default: [] },
            domain: { type: [signalSchema], default: [] },
            html: { type: [signalSchema], default: [] }
        },
        inspection: {
            type: inspectionSchema,
            required: true
        },
        reputation: {
            type: reputationSchema,
            default: () => ({ status: "not_checked", provider: null })
        },
        limitations: {
            type: [String],
            default: [
                "External threat reputation was not checked (status: not_checked).",
                "Rule-based URL, redirect, and header checks cannot detect every phishing or malware site.",
                "A LOW threat risk rating is not a guarantee that a website is safe."
            ]
        }
    },
    {
        timestamps: true
    }
);

// Indexes for efficient querying by user, V2 threatRisk, and creation date
scanSchema.index({ userId: 1, createdAt: -1 });
scanSchema.index({ userId: 1, "assessment.threatRisk": 1, createdAt: -1 });

// Ensure credentials cannot leak via any URL field before validation/save
scanSchema.pre("save", function () {
    if (this.url) {
        this.url = stripCredentials(this.url);
    }
    if (this.inspection) {
        if (this.inspection.originalUrl) {
            this.inspection.originalUrl = stripCredentials(this.inspection.originalUrl);
        }
        if (this.inspection.finalUrl) {
            this.inspection.finalUrl = stripCredentials(this.inspection.finalUrl);
        }
        if (Array.isArray(this.inspection.redirectChain)) {
            for (const hop of this.inspection.redirectChain) {
                if (hop.from) hop.from = stripCredentials(hop.from);
                if (hop.to) hop.to = stripCredentials(hop.to);
            }
        }
        if (Array.isArray(this.inspection.hopTelemetry)) {
            for (const hop of this.inspection.hopTelemetry) {
                if (hop.requestedUrl) hop.requestedUrl = stripCredentials(hop.requestedUrl);
                if (hop.normalizedUrl) hop.normalizedUrl = stripCredentials(hop.normalizedUrl);
                if (hop.locationTarget) hop.locationTarget = stripCredentials(hop.locationTarget);
            }
        }
        if (Array.isArray(this.inspection.redirectTransitions)) {
            for (const tr of this.inspection.redirectTransitions) {
                if (tr.from) tr.from = stripCredentials(tr.from);
                if (tr.to) tr.to = stripCredentials(tr.to);
            }
        }
    }
});

scanSchema.set("toJSON", {
    virtuals: true,
    transform: (doc, ret) => {
        ret.id = ret._id.toString();
        delete ret.__v;
        return ret;
    }
});

const Scan = mongoose.models.Scan || mongoose.model("Scan", scanSchema);

export { stripCredentials };
export default Scan;
