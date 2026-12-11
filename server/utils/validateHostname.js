import net from "node:net";

const PROHIBITED_INTERNAL_SUFFIXES = [
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa"
];

const RESERVED_NON_INTERNAL_SUFFIXES = [
    ".test",
    ".invalid",
    ".example"
];

const DNS_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * Classifies a hostname as valid, prohibited internal (SSRF target), or invalid syntax.
 * @param {string} hostname
 * @returns {{ valid: boolean, category: "valid" | "prohibited_internal" | "invalid_syntax", reason: string | null }}
 */
export function classifyHostname(hostname) {
    if (typeof hostname !== "string" || hostname.trim() === "") {
        return {
            valid: false,
            category: "invalid_syntax",
            reason: "Hostname is empty"
        };
    }

    const host = hostname.trim().toLowerCase().replace(/\.$/, "");

    if (!host || host.length > 253) {
        return {
            valid: false,
            category: "invalid_syntax",
            reason: "Hostname length is invalid"
        };
    }

    // IP literals are evaluated separately by IP policy checks.
    if (net.isIP(host) !== 0) {
        return {
            valid: false,
            category: "invalid_syntax",
            reason: "Hostname is an IP literal"
        };
    }

    const labels = host.split(".");
    for (const label of labels) {
        if (label.length < 1 || label.length > 63 || !DNS_LABEL_REGEX.test(label)) {
            return {
                valid: false,
                category: "invalid_syntax",
                reason: "Hostname contains invalid DNS label syntax"
            };
        }
    }

    if (
        host === "localhost" ||
        PROHIBITED_INTERNAL_SUFFIXES.some(suffix => host.endsWith(suffix))
    ) {
        return {
            valid: false,
            category: "prohibited_internal",
            reason: "Hostname targets a prohibited internal or local domain"
        };
    }

    // Single-label valid DNS names (e.g. intranet, metadata, redis) refer to internal services.
    if (labels.length < 2) {
        return {
            valid: false,
            category: "prohibited_internal",
            reason: "Single-label internal hostnames are prohibited"
        };
    }

    if (RESERVED_NON_INTERNAL_SUFFIXES.some(suffix => host.endsWith(suffix))) {
        return {
            valid: false,
            category: "invalid_syntax",
            reason: "Hostname uses a reserved special-use domain"
        };
    }

    return {
        valid: true,
        category: "valid",
        reason: null
    };
}

function validateHostname(hostname) {
    return classifyHostname(hostname).valid;
}

export default validateHostname;
