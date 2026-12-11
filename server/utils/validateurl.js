import net from "node:net";
import { classifyHostname } from "./validateHostname.js";

/**
 * Validates raw user URL input and classifies any syntax/input-level rejection
 * before any DNS or network inspection is attempted.
 */
export function validateInputUrl(input) {
    if (typeof input !== "string" || input.trim() === "") {
        return {
            valid: false,
            code: "URL_INVALID",
            reason: "A valid absolute HTTP or HTTPS URL is required.",
            hasCredentials: false,
            parsed: null
        };
    }

    let parsed;
    try {
        parsed = new URL(input.trim());
    } catch {
        return {
            valid: false,
            code: "URL_INVALID",
            reason: "The submitted URL is malformed.",
            hasCredentials: false,
            parsed: null
        };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return {
            valid: false,
            code: "URL_INVALID",
            reason: "Only absolute HTTP and HTTPS URLs are allowed.",
            hasCredentials: false,
            parsed
        };
    }

    if (parsed.username || parsed.password) {
        return {
            valid: false,
            code: "URL_CREDENTIALS_REJECTED",
            reason: "URLs with embedded credentials (user:pass@) are rejected by input validation and are never transmitted.",
            hasCredentials: true,
            parsed
        };
    }

    const expectedPort = parsed.protocol === "https:" ? 443 : 80;
    const port = parsed.port ? Number(parsed.port) : expectedPort;
    if (!Number.isInteger(port) || port !== expectedPort) {
        return {
            valid: false,
            code: "URL_INVALID",
            reason: "Non-standard URL ports are not allowed.",
            hasCredentials: false,
            parsed
        };
    }

    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
    if (!hostname) {
        return {
            valid: false,
            code: "HOSTNAME_INVALID",
            reason: "The URL does not contain a valid hostname.",
            hasCredentials: false,
            parsed
        };
    }

    if (net.isIP(hostname) === 0) {
        const hostCheck = classifyHostname(hostname);
        if (!hostCheck.valid && hostCheck.category === "invalid_syntax") {
            return {
                valid: false,
                code: "HOSTNAME_INVALID",
                reason: hostCheck.reason || "The destination hostname syntax is invalid.",
                hasCredentials: false,
                parsed
            };
        }
    }

    return {
        valid: true,
        code: null,
        reason: null,
        hasCredentials: false,
        parsed
    };
}

function validateurl(input) {
    if (typeof input !== "string" || input.trim() === "") return false;
    try {
        const parsedurl = new URL(input);
        if (parsedurl.protocol !== "http:" && parsedurl.protocol !== "https:") return false;
        return true;
    } catch {
        return false;
    }
}

export default validateurl;
