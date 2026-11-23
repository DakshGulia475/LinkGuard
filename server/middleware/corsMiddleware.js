const DEFAULT_DEV_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000"
];

export function corsMiddleware(req, res, next) {
    const origin = req.headers.origin;
    const clientUrl = process.env.CLIENT_URL ? process.env.CLIENT_URL.trim() : null;
    const isProd = process.env.NODE_ENV === "production";

    let allowed = false;

    if (!origin) {
        // Direct, non-browser, or same-origin request
        allowed = true;
    } else if (clientUrl && origin === clientUrl) {
        allowed = true;
    } else if (!isProd) {
        // In development/test mode, allow Vite dev origins or localhost/127.0.0.1 on any port
        if (
            DEFAULT_DEV_ORIGINS.includes(origin) ||
            /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)
        ) {
            allowed = true;
        }
    }

    if (origin && allowed) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader(
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, DELETE, OPTIONS, HEAD"
        );
        res.setHeader(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Requested-With, Accept"
        );
        res.setHeader("Access-Control-Allow-Credentials", "true");
        res.setHeader("Access-Control-Max-Age", "86400");
    }

    if (req.method === "OPTIONS") {
        if (!allowed && isProd && origin) {
            return res.status(403).json({ message: "CORS origin not allowed" });
        }
        return res.sendStatus(204);
    }

    next();
}

export default corsMiddleware;
