import pino from "pino";

const REDACT_PATHS = [
    "req.headers.authorization",
    "req.headers.cookie",
    "*.authorization",
    "*.password",
    "*.passwordHash",
    "*.token",
    "*.jwt",
    "*.apiKey",
    "*.secret",
    "password",
    "passwordHash",
    "token",
    "jwt",
    "apiKey",
    "secret"
];

/**
 * Sanitizes a URL for safe structured logging by stripping credentials,
 * fragments, and redacting query parameter values.
 */
export function sanitizeUrlForLog(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "[invalid-url]";
    try {
        const u = new URL(rawUrl);
        u.username = "";
        u.password = "";
        u.hash = "";
        for (const key of Array.from(u.searchParams.keys())) {
            u.searchParams.set(key, "REDACTED");
        }
        return u.href;
    } catch {
        return "[invalid-url]";
    }
}

export function createLogger(options = {}) {
    const level =
        options.level ||
        process.env.LOG_LEVEL ||
        (process.env.NODE_ENV === "test" ? "silent" : "info");

    return pino(
        {
            level,
            redact: {
                paths: REDACT_PATHS,
                censor: "[REDACTED]"
            },
            base: { service: "linkguard-server" }
        },
        options.destination
    );
}

const logger = createLogger();

export default logger;
