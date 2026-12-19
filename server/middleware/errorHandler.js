import logger from "../utils/logger.js";

export function notFoundHandler(req, res) {
    return res.status(404).json({
        message: `Route not found: ${req.method} ${req.originalUrl}`
    });
}

export function errorHandler(err, req, res, next) {
    // If headers have already been sent to client, delegate to default Express handler
    if (res.headersSent) {
        return next(err);
    }

    // 1. Handle malformed JSON payload from express.json()
    if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
        return res.status(400).json({
            message: "Malformed JSON payload"
        });
    }

    // 2. Handle Mongoose CastError (e.g. invalid ObjectId format)
    if (err.name === "CastError") {
        return res.status(400).json({
            message: `Invalid ${err.path || "id"} format`
        });
    }

    // 3. Handle Mongoose ValidationError
    if (err.name === "ValidationError") {
        const errors = Object.values(err.errors || {}).map((e) => e.message);
        return res.status(400).json({
            message: "Validation failed",
            errors
        });
    }

    // 4. Default error handling
    const statusCode =
        typeof err.status === "number"
            ? err.status
            : typeof err.statusCode === "number"
              ? err.statusCode
              : 500;

    // Never leak internal stack traces or database connection strings
    const message =
        statusCode === 500
            ? "Internal server error"
            : err.message || "An unexpected error occurred";

    logger.error({ err: err?.message, statusCode }, "Unhandled error");

    return res.status(statusCode).json({
        message
    });
}

export default errorHandler;
