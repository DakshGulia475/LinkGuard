import net from "node:net";
import { parse as parseDomain } from "tldts";
import { createTtlCache } from "./cache.js";

const RDAP_TIMEOUT_MS = 3000;
const RDAP_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour

const rdapCache = createTtlCache({
    maxEntries: 500,
    defaultTtlMs: RDAP_CACHE_TTL_MS
});

/**
 * Looks up domain registration age via RDAP for a validated registrable domain.
 * Never fetches raw user-supplied URLs.
 */
export async function lookupDomainAge(hostnameOrUrl, options = {}) {
    if (!hostnameOrUrl || typeof hostnameOrUrl !== "string") {
        return {
            status: "unavailable",
            domain: null,
            registrationDate: null,
            ageDays: null,
            registrar: null,
            reason: "No hostname provided"
        };
    }

    if (options.enabled === false || process.env.RDAP_ENABLED === "false") {
        return {
            status: "not_checked",
            domain: null,
            registrationDate: null,
            ageDays: null,
            registrar: null,
            reason: "RDAP lookup disabled"
        };
    }

    let hostname = hostnameOrUrl;
    try {
        if (hostnameOrUrl.includes("://")) {
            hostname = new URL(hostnameOrUrl).hostname;
        }
    } catch {
        // treat as hostname
    }
    hostname = hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");

    if (!hostname || net.isIP(hostname) !== 0) {
        return {
            status: "not_applicable",
            domain: null,
            registrationDate: null,
            ageDays: null,
            registrar: null,
            reason: "RDAP domain age is not applicable to IP literals"
        };
    }

    const tld = parseDomain(hostname, { allowPrivateDomains: false });
    const registrableDomain = tld.domain;
    if (!registrableDomain) {
        return {
            status: "unavailable",
            domain: hostname,
            registrationDate: null,
            ageDays: null,
            registrar: null,
            reason: "Could not determine registrable domain"
        };
    }

    if (!options.bypassCache) {
        const cached = rdapCache.get(registrableDomain);
        if (cached) return cached;
    }

    const fetchImpl = options.fetchImpl || fetch;
    const timeoutMs = options.timeoutMs || RDAP_TIMEOUT_MS;
    const baseUrl = (process.env.RDAP_BASE_URL || "https://rdap.org/domain/").replace(/\/?$/, "/");
    const endpoint = `${baseUrl}${encodeURIComponent(registrableDomain)}`;

    try {
        const res = await fetchImpl(endpoint, {
            method: "GET",
            headers: { Accept: "application/rdap+json, application/json" },
            signal: AbortSignal.timeout(timeoutMs)
        });

        if (res.status === 404) {
            const result = {
                status: "unsupported_tld",
                domain: registrableDomain,
                registrationDate: null,
                ageDays: null,
                registrar: null,
                reason: "RDAP record not found or TLD unsupported"
            };
            if (!options.bypassCache) rdapCache.set(registrableDomain, result, 10 * 60 * 1000);
            return result;
        }

        if (res.status === 429 || !res.ok) {
            return {
                status: "unavailable",
                domain: registrableDomain,
                registrationDate: null,
                ageDays: null,
                registrar: null,
                reason: res.status === 429 ? "RDAP rate limited" : `RDAP HTTP ${res.status}`
            };
        }

        const data = await res.json();
        const events = Array.isArray(data?.events) ? data.events : [];
        const regEvent = events.find((e) => e?.eventAction === "registration" && e?.eventDate);

        if (!regEvent) {
            const result = {
                status: "missing_data",
                domain: registrableDomain,
                registrationDate: null,
                ageDays: null,
                registrar: null,
                reason: "RDAP response did not include a registration date"
            };
            if (!options.bypassCache) rdapCache.set(registrableDomain, result, 10 * 60 * 1000);
            return result;
        }

        const regTime = Date.parse(regEvent.eventDate);
        if (Number.isNaN(regTime)) {
            return {
                status: "missing_data",
                domain: registrableDomain,
                registrationDate: null,
                ageDays: null,
                registrar: null,
                reason: "Invalid registration date in RDAP response"
            };
        }

        const ageDays = Math.max(0, Math.floor((Date.now() - regTime) / (1000 * 60 * 60 * 24)));
        const registrarEntity = Array.isArray(data?.entities)
            ? data.entities.find((e) => Array.isArray(e?.roles) && e.roles.includes("registrar"))
            : null;
        const registrar = registrarEntity?.vcardArray?.[1]?.find((v) => v[0] === "fn")?.[3] || null;

        const result = {
            status: "available",
            domain: registrableDomain,
            registrationDate: new Date(regTime).toISOString(),
            ageDays,
            registrar,
            reason: null
        };

        if (!options.bypassCache) rdapCache.set(registrableDomain, result);
        return result;
    } catch (error) {
        return {
            status: "unavailable",
            domain: registrableDomain,
            registrationDate: null,
            ageDays: null,
            registrar: null,
            reason: error?.name === "TimeoutError" ? "RDAP lookup timed out" : "RDAP provider unavailable"
        };
    }
}

export function clearRdapCache() {
    rdapCache.clear();
}
