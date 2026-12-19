import express from "express";
import dotenv from "dotenv";
import helmet from "helmet";
import { fileURLToPath } from "node:url";
import ipaddr from "ipaddr.js";
import { connectDB } from "./config/db.js";
import urlRoutes from "./routes/urlRoutes.js";
import authRoutes from "./routes/authRoutes.js";
import scanRoutes from "./routes/scanRoutes.js";
import corsMiddleware from "./middleware/corsMiddleware.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import { scanRateLimiter } from "./middleware/rateLimiter.js";
import logger from "./utils/logger.js";

dotenv.config();

const app = express();

export function parseTrustProxy(val) {
    if (val === undefined || val === null) {
        return null;
    }
    if (typeof val !== "string" || !val.trim()) {
        return null;
    }

    const trimmed = val.trim();

    if (trimmed.toLowerCase() === "false") {
        return false;
    }

    if (trimmed.toLowerCase() === "true") {
        throw new Error(
            "TRUST_PROXY='true' is not permitted because it blindly trusts arbitrary proxies. Specify a numeric hop count (e.g. '1') or trusted IP/subnet list (e.g. '127.0.0.1, 10.0.0.0/8')."
        );
    }

    // Numeric hop count
    if (/^\d+$/.test(trimmed)) {
        const hops = Number(trimmed);
        if (hops < 1 || hops > 10) {
            throw new Error(
                `Invalid TRUST_PROXY hop count: ${trimmed}. Must be an integer between 1 and 10.`
            );
        }
        return hops;
    }

    // Comma-separated list of IPs, CIDRs, or Express predefined keywords
    const PREDEFINED_KEYWORDS = new Set(["loopback", "linklocal", "uniquelocal"]);
    const items = trimmed.split(",").map((s) => s.trim()).filter(Boolean);

    if (items.length === 0) {
        throw new Error("Invalid TRUST_PROXY value: empty address list.");
    }

    for (const item of items) {
        if (PREDEFINED_KEYWORDS.has(item.toLowerCase())) {
            continue;
        }

        let valid = false;
        if (item.includes("/")) {
            try {
                ipaddr.parseCIDR(item);
                valid = true;
            } catch {
                valid = false;
            }
        } else {
            valid = ipaddr.isValid(item);
        }

        if (!valid) {
            throw new Error(
                `Invalid TRUST_PROXY entry: '${item}'. Must be a valid numeric hop count, IP address, CIDR subnet, or loopback/linklocal/uniquelocal.`
            );
        }
    }

    return items.length === 1 ? items[0] : items;
}

// 0. Configure Proxy Trust (disabled by default; strictly validated if provided)
if (process.env.TRUST_PROXY) {
    const trusted = parseTrustProxy(process.env.TRUST_PROXY);
    if (trusted !== null) {
        app.set("trust proxy", trusted);
    }
}

// 0b. Security Headers (CSP disabled on JSON API server so separate frontend/CORS is unaffected)
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" }
}));

// 1. CORS Preflight & Origin Handling
app.use(corsMiddleware);

// 2. Body Parser (explicit 16kb limit for JSON API requests)
app.use(express.json({ limit: "16kb" }));

// 3. Health Check
app.get("/health", (req, res) => {
    res.status(200).json({
        status: "ok",
        message: "LinkGuard backend is running"
    });
});

// 4. Rate Limiting on URL Scanner
app.use("/api/check-url", scanRateLimiter);

// 5. API Routes (Auth router handles route-specific auth rate limiting)
app.use("/api", urlRoutes);
app.use("/api/auth", authRoutes);
app.use("/api/scans", scanRoutes);

// 6. 404 & Centralized Error Handlers
app.use(notFoundHandler);
app.use(errorHandler);

const PORT = process.env.PORT || 5000;

async function startServer() {
    try {
        await connectDB(process.env.MONGODB_URI);
        logger.info("MongoDB connection successful");
        app.listen(PORT, () => {
            logger.info({ port: PORT }, "LinkGuard server running");
        });
    } catch (error) {
        logger.error({ err: error?.message }, "Failed to start server");
        process.exit(1);
    }
}

const isDirectExecution =
    process.argv[1] && process.argv[1] === fileURLToPath(import.meta.url);

if (isDirectExecution && process.env.NODE_ENV !== "test") {
    startServer();
}

export { app, startServer };
export default app;
