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
        redirectCount: {
            type: Number,
            default: 0
        },
        redirectChain: {
            type: [redirectHopSchema],
            default: []
        },
        securityHeaders: {
            type: mongoose.Schema.Types.Mixed,
            default: null
        }
    },
    { _id: false }
);

const assessmentSchema = new mongoose.Schema(
    {
        riskLevel: {
            type: String,
            required: true,
            enum: ["low", "medium", "high", "inconclusive"]
        },
        status: {
            type: String,
            required: true,
            enum: ["completed", "partial", "inconclusive"]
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
        }
    },
    { _id: false }
);

const scanSchema = new mongoose.Schema(
    {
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
            http: { type: [signalSchema], default: [] }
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
                "No external threat-reputation service was consulted.",
                "Rule-based indicators cannot identify every malicious URL.",
                "A low risk assessment is not a guarantee that a destination is safe."
            ]
        }
    },
    {
        timestamps: true
    }
);

// Indexes for efficient querying by user, risk level, and creation date
scanSchema.index({ userId: 1, createdAt: -1 });
scanSchema.index({ userId: 1, "assessment.riskLevel": 1, createdAt: -1 });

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
