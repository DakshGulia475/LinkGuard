import { createTtlCache } from "./cache.js";

const DEFAULT_TIMEOUT_MS = 3000;
const THREAT_INTEL_CACHE_TTL_MS = 5 * 60 * 1000;
const OPENPHISH_FEED_TTL_MS = 15 * 60 * 1000;
const MAX_OPENPHISH_BYTES = 5 * 1024 * 1024;
const MAX_CHAIN_URLS = 7;

const threatIntelCache = createTtlCache({
    maxEntries: 500,
    defaultTtlMs: THREAT_INTEL_CACHE_TTL_MS
});

const openPhishFeedCache = createTtlCache({
    maxEntries: 2,
    defaultTtlMs: OPENPHISH_FEED_TTL_MS
});

const providerCooldowns = new Map();

function isCoolingDown(provider, now = Date.now()) {
    const until = providerCooldowns.get(provider);
    if (!until) return false;
    if (now >= until) {
        providerCooldowns.delete(provider);
        return false;
    }
    return true;
}

function setCooldownFromResponse(provider, response, fallbackMs = 60_000) {
    const retryAfter = response?.headers?.get?.("retry-after");
    let waitMs = fallbackMs;
    if (retryAfter && /^\d+$/.test(retryAfter.trim())) {
        waitMs = Math.min(300_000, Math.max(5_000, Number(retryAfter.trim()) * 1000));
    }
    providerCooldowns.set(provider, Date.now() + waitMs);
}

async function checkUrlhaus(targetUrl, { fetchImpl = fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (isCoolingDown("urlhaus")) {
        return { provider: "urlhaus", status: "unavailable", detail: "Rate limit cooldown active" };
    }

    const endpoint = process.env.URLHAUS_API_URL || "https://urlhaus-api.abuse.ch/v1/url/";
    const headers = { "Content-Type": "application/x-www-form-urlencoded" };
    if (process.env.URLHAUS_AUTH_KEY) {
        headers["Auth-Key"] = process.env.URLHAUS_AUTH_KEY;
    }

    try {
        const body = new URLSearchParams({ url: targetUrl }).toString();
        const res = await fetchImpl(endpoint, {
            method: "POST",
            headers,
            body,
            redirect: "error",
            signal: AbortSignal.timeout(timeoutMs)
        });

        if (res.status === 429) {
            setCooldownFromResponse("urlhaus", res);
            return { provider: "urlhaus", status: "unavailable", detail: "Rate limited (HTTP 429)" };
        }
        if (!res.ok) {
            return { provider: "urlhaus", status: "unavailable", detail: `HTTP ${res.status}` };
        }

        const data = await res.json();
        if (data?.query_status === "ok") {
            return {
                provider: "urlhaus",
                status: "malicious",
                detail: data.threat || "Listed in URLhaus malware database",
                reference: data.urlhaus_reference || null
            };
        }
        if (data?.query_status === "no_results") {
            return { provider: "urlhaus", status: "clean", detail: "No match in URLhaus" };
        }
        return { provider: "urlhaus", status: "unavailable", detail: `Unexpected status: ${data?.query_status || "unknown"}` };
    } catch (error) {
        return {
            provider: "urlhaus",
            status: "unavailable",
            detail: error?.name === "TimeoutError" ? "Request timed out" : "Provider unavailable"
        };
    }
}

async function readBoundedText(res, maxBytes) {
    const contentLength = res.headers?.get?.("content-length");
    if (contentLength && /^\d+$/.test(contentLength.trim()) && Number(contentLength.trim()) > maxBytes) {
        throw new Error("OPENPHISH_OVERSIZED");
    }

    if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
                total += value.byteLength;
                if (total > maxBytes) {
                    await reader.cancel().catch(() => {});
                    throw new Error("OPENPHISH_OVERSIZED");
                }
                chunks.push(value);
            }
        }
        return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
    }

    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
        throw new Error("OPENPHISH_OVERSIZED");
    }
    return text;
}

async function checkOpenPhish(targetUrl, { fetchImpl = fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (isCoolingDown("openphish")) {
        return { provider: "openphish", status: "unavailable", detail: "Rate limit cooldown active" };
    }

    const feedUrl = process.env.OPENPHISH_FEED_URL || "https://openphish.com/feed.txt";
    let feedSet = openPhishFeedCache.get(feedUrl);

    if (!feedSet) {
        try {
            const res = await fetchImpl(feedUrl, {
                method: "GET",
                redirect: "error",
                signal: AbortSignal.timeout(timeoutMs)
            });

            if (res.status === 429) {
                setCooldownFromResponse("openphish", res);
                return { provider: "openphish", status: "unavailable", detail: "Rate limited (HTTP 429)" };
            }
            if (!res.ok) {
                return { provider: "openphish", status: "unavailable", detail: `HTTP ${res.status}` };
            }

            const text = await readBoundedText(res, MAX_OPENPHISH_BYTES);
            feedSet = new Set(
                text
                    .split(/\r?\n/)
                    .map((line) => line.trim())
                    .filter(Boolean)
            );
            openPhishFeedCache.set(feedUrl, feedSet);
        } catch (error) {
            return {
                provider: "openphish",
                status: "unavailable",
                detail: error?.message === "OPENPHISH_OVERSIZED"
                    ? "Feed exceeded size limit"
                    : error?.name === "TimeoutError"
                        ? "Request timed out"
                        : "Provider unavailable"
            };
        }
    }

    const normalized = targetUrl.replace(/\/$/, "");
    const isListed = feedSet.has(targetUrl) || feedSet.has(normalized) || feedSet.has(`${normalized}/`);
    if (isListed) {
        return {
            provider: "openphish",
            status: "malicious",
            detail: "URL matched active OpenPhish phishing feed"
        };
    }
    return { provider: "openphish", status: "clean", detail: "No match in OpenPhish feed" };
}

async function checkGoogleSafeBrowsing(targetUrl, { fetchImpl = fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    if (!apiKey) {
        return null; // Optional provider disabled
    }
    if (isCoolingDown("google_safe_browsing")) {
        return { provider: "google_safe_browsing", status: "unavailable", detail: "Rate limit cooldown active" };
    }

    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    try {
        const res = await fetchImpl(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            redirect: "error",
            body: JSON.stringify({
                client: { clientId: "linkguard", clientVersion: "2.0.0" },
                threatInfo: {
                    threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    platformTypes: ["ANY_PLATFORM"],
                    threatEntryTypes: ["URL"],
                    threatEntries: [{ url: targetUrl }]
                }
            }),
            signal: AbortSignal.timeout(timeoutMs)
        });

        if (res.status === 429) {
            setCooldownFromResponse("google_safe_browsing", res);
            return { provider: "google_safe_browsing", status: "unavailable", detail: "Rate limited (HTTP 429)" };
        }
        if (!res.ok) {
            return { provider: "google_safe_browsing", status: "unavailable", detail: `HTTP ${res.status}` };
        }

        const data = await res.json();
        if (Array.isArray(data?.matches) && data.matches.length > 0) {
            return {
                provider: "google_safe_browsing",
                status: "malicious",
                detail: `Matched ${data.matches[0].threatType || "threat"} in Google Safe Browsing`
            };
        }
        return { provider: "google_safe_browsing", status: "clean", detail: "No match in Google Safe Browsing" };
    } catch (error) {
        return {
            provider: "google_safe_browsing",
            status: "unavailable",
            detail: error?.name === "TimeoutError" ? "Request timed out" : "Provider unavailable"
        };
    }
}

/**
 * Checks configured threat-intelligence providers (URLhaus, OpenPhish, optional Google Safe Browsing).
 * Never treats provider unavailability as clean.
 */
export async function checkThreatIntelligence(targetUrl, options = {}) {
    if (!targetUrl || typeof targetUrl !== "string") {
        return {
            status: "not_checked",
            provider: null,
            checkedProviders: [],
            matches: [],
            checkedAt: null
        };
    }

    if (options.enabled === false || process.env.THREAT_INTEL_ENABLED === "false") {
        return {
            status: "not_checked",
            provider: null,
            checkedProviders: [],
            matches: [],
            checkedAt: null
        };
    }

    if (!options.bypassCache) {
        const cached = threatIntelCache.get(targetUrl);
        if (cached) return cached;
    }

    const checks = [
        checkUrlhaus(targetUrl, options),
        checkOpenPhish(targetUrl, options)
    ];
    if (process.env.GOOGLE_SAFE_BROWSING_API_KEY) {
        checks.push(checkGoogleSafeBrowsing(targetUrl, options));
    }

    const results = (await Promise.all(checks)).filter(Boolean);
    const matches = results.filter((r) => r.status === "malicious");
    const suspicious = results.filter((r) => r.status === "suspicious");
    const clean = results.filter((r) => r.status === "clean");
    const unavailable = results.filter((r) => r.status === "unavailable");

    let status;
    if (matches.length > 0) {
        status = "malicious";
    } else if (suspicious.length > 0) {
        status = "suspicious";
    } else if (unavailable.length === results.length) {
        status = "unavailable";
    } else if (unavailable.length > 0) {
        // At least one provider was clean, but others were unavailable:
        // do NOT claim full clean reputation when providers are unavailable.
        status = "unavailable";
    } else if (clean.length > 0) {
        status = "clean";
    } else {
        status = "not_checked";
    }

    const summary = {
        status,
        provider: matches.length > 0
            ? matches.map((m) => m.provider).join(", ")
            : results.map((r) => r.provider).join(", ") || null,
        checkedProviders: results,
        matches: matches.map((m) => ({
            provider: m.provider,
            detail: m.detail,
            reference: m.reference || null
        })),
        checkedAt: new Date().toISOString()
    };

    // Only cache if not completely unavailable, or cache briefly (30s) when unavailable
    const ttl = status === "unavailable" ? 30_000 : THREAT_INTEL_CACHE_TTL_MS;
    if (!options.bypassCache) {
        threatIntelCache.set(targetUrl, summary, ttl);
    }

    return summary;
}

/**
 * Checks threat intelligence across a deduplicated list of URLs (initial, intermediate, final).
 * Any confirmed malicious match is preserved even if the final URL is clean.
 */
export async function checkThreatIntelligenceChain(urls = [], options = {}) {
    const checker = options.checker || checkThreatIntelligence;
    const uniqueUrls = [];
    const seen = new Set();

    for (const raw of urls) {
        if (typeof raw !== "string" || !raw.trim()) continue;
        let normalized = raw.trim();
        try {
            const u = new URL(normalized);
            u.username = "";
            u.password = "";
            u.hash = "";
            normalized = u.href;
        } catch {
            continue;
        }
        if (!seen.has(normalized)) {
            seen.add(normalized);
            uniqueUrls.push(normalized);
            if (uniqueUrls.length >= MAX_CHAIN_URLS) break;
        }
    }

    if (uniqueUrls.length === 0) {
        return {
            status: "not_checked",
            provider: null,
            checkedProviders: [],
            matches: [],
            checkedUrls: [],
            checkedAt: null
        };
    }

    const perUrlResults = await Promise.all(
        uniqueUrls.map((u) => checker(u, options))
    );

    const active = perUrlResults.filter((r) => r && r.status !== "not_checked");
    if (active.length === 0) {
        return {
            status: "not_checked",
            provider: null,
            checkedProviders: [],
            matches: [],
            checkedUrls: uniqueUrls,
            checkedAt: null
        };
    }

    const allMatches = [];
    const matchingProviders = new Set();
    const allProviderNames = new Set();
    const checkedProviders = [];
    let hasSuspicious = false;
    let hasUnavailable = false;

    for (let i = 0; i < perUrlResults.length; i++) {
        const res = perUrlResults[i];
        const checkedUrl = uniqueUrls[i];
        if (!res || res.status === "not_checked") continue;

        if (res.status === "malicious") {
            for (const m of res.matches || []) {
                allMatches.push({ ...m, url: checkedUrl });
                if (m.provider) matchingProviders.add(m.provider);
            }
            if ((res.matches || []).length === 0 && res.provider) {
                matchingProviders.add(res.provider);
                allMatches.push({ provider: res.provider, detail: "Matched threat intelligence", url: checkedUrl });
            }
        } else if (res.status === "suspicious") {
            hasSuspicious = true;
        } else if (res.status === "unavailable") {
            hasUnavailable = true;
        }

        for (const cp of res.checkedProviders || []) {
            if (cp.provider) allProviderNames.add(cp.provider);
            checkedProviders.push({ ...cp, url: checkedUrl });
        }
        if (res.provider) {
            for (const p of res.provider.split(",").map((s) => s.trim()).filter(Boolean)) {
                allProviderNames.add(p);
            }
        }
    }

    let status;
    if (allMatches.length > 0) {
        status = "malicious";
    } else if (hasSuspicious) {
        status = "suspicious";
    } else if (hasUnavailable) {
        status = "unavailable";
    } else {
        status = "clean";
    }

    return {
        status,
        provider: matchingProviders.size > 0
            ? Array.from(matchingProviders).join(", ")
            : Array.from(allProviderNames).join(", ") || null,
        checkedProviders,
        matches: allMatches,
        checkedUrls: uniqueUrls,
        checkedAt: new Date().toISOString()
    };
}

export function clearThreatIntelCaches() {
    threatIntelCache.clear();
    openPhishFeedCache.clear();
    providerCooldowns.clear();
}
