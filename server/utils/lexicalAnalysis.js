import net from "node:net";
import { domainToUnicode } from "node:url";
import { parse as parseDomain } from "tldts";

const PROTECTED_BRANDS = [
    { brand: "google", domains: ["google.com", "accounts.google.com", "googleapis.com"] },
    { brand: "apple", domains: ["apple.com", "icloud.com"] },
    { brand: "microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com"] },
    { brand: "paypal", domains: ["paypal.com"] },
    { brand: "amazon", domains: ["amazon.com", "amazonaws.com"] },
    { brand: "facebook", domains: ["facebook.com", "fb.com"] },
    { brand: "instagram", domains: ["instagram.com"] },
    { brand: "netflix", domains: ["netflix.com"] },
    { brand: "github", domains: ["github.com", "githubusercontent.com"] },
    { brand: "linkedin", domains: ["linkedin.com"] },
    { brand: "chase", domains: ["chase.com"] },
    { brand: "wellsfargo", domains: ["wellsfargo.com"] },
    { brand: "coinbase", domains: ["coinbase.com"] },
    { brand: "binance", domains: ["binance.com"] },
    { brand: "dropbox", domains: ["dropbox.com"] },
    { brand: "adobe", domains: ["adobe.com"] }
];

// Common Cyrillic/Greek/Unicode confusables -> Latin ASCII
const CONFUSABLE_MAP = new Map([
    ["\u0430", "a"], ["\u0435", "e"], ["\u043e", "o"], ["\u0440", "p"],
    ["\u0441", "c"], ["\u0443", "y"], ["\u0445", "x"], ["\u0456", "i"],
    ["\u0458", "j"], ["\u04cf", "l"], ["\u04bb", "h"], ["\u0455", "s"],
    ["\u043d", "h"], ["\u043c", "m"], ["\u0442", "t"], ["\u043a", "k"],
    ["\u03b1", "a"], ["\u03b5", "e"], ["\u03bf", "o"], ["\u03c1", "p"],
    ["\u03b9", "i"], ["\u03ba", "k"], ["\u03bd", "v"]
]);

const SUSPICIOUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".ps1", ".vbs", ".hta", ".jar"
];

const CREDENTIAL_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "password",
    "webscr", "cmd=_login", "update-account", "confirm-identity", "reset-password"
];

const OPEN_REDIRECT_PARAM_REGEX = /(?:^|[?&])(redirect|redirect_uri|url|next|return|returnurl|goto|dest|target)=(https?%3a%2f%2f|https?:\/\/)/i;

function toConfusableSkeleton(str) {
    let out = "";
    for (const ch of str.toLowerCase()) {
        if (CONFUSABLE_MAP.has(ch)) {
            out += CONFUSABLE_MAP.get(ch);
        } else {
            out += ch;
        }
    }
    return out
        .replace(/0/g, "o")
        .replace(/1/g, "l")
        .replace(/3/g, "e")
        .replace(/5/g, "s")
        .replace(/rn/g, "m")
        .replace(/vv/g, "w");
}

function hasMixedOrConfusableScript(unicodeHost) {
    let hasLatin = false;
    let hasNonLatinConfusable = false;
    for (const ch of unicodeHost) {
        if (/[a-z]/i.test(ch)) {
            hasLatin = true;
        } else if (CONFUSABLE_MAP.has(ch)) {
            hasNonLatinConfusable = true;
        }
    }
    // Either mixed script with confusables OR pure confusable non-Latin impersonation (e.g. Cyrillic "аррӏе")
    return hasNonLatinConfusable && (hasLatin || unicodeHost.length >= 3);
}

function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
        let prev = dp[0];
        dp[0] = i;
        for (let j = 1; j <= n; j++) {
            const temp = dp[j];
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
            prev = temp;
        }
    }
    return dp[n];
}

function isOwnedByBrand(registrableDomain, brandEntry) {
    if (!registrableDomain) return false;
    return brandEntry.domains.includes(registrableDomain.toLowerCase());
}

/**
 * Performs offline lexical analysis on a parsed URL.
 * Returns an array of structured signal objects.
 */
export function analyzeLexicalUrl(parsedUrl) {
    const signals = [];
    if (!parsedUrl) return signals;

    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    const isIp = net.isIP(hostname) !== 0;

    let registrableDomain = null;
    let sld = "";
    let subdomain = "";
    let unicodeHost = hostname;

    if (!isIp) {
        const tld = parseDomain(hostname, { allowPrivateDomains: false });
        registrableDomain = tld.domain || null;
        subdomain = tld.subdomain || "";
        if (registrableDomain && tld.publicSuffix) {
            sld = registrableDomain.slice(0, -(tld.publicSuffix.length + 1));
        } else {
            sld = hostname.split(".")[0] || "";
        }
        try {
            unicodeHost = domainToUnicode(hostname) || hostname;
        } catch {
            unicodeHost = hostname;
        }
    }

    // 1. Homograph / Confusable Unicode analysis
    if (!isIp && hasMixedOrConfusableScript(unicodeHost)) {
        const skeletonHost = toConfusableSkeleton(unicodeHost);
        const matchedBrand = PROTECTED_BRANDS.find(
            (b) => !isOwnedByBrand(registrableDomain, b) && skeletonHost.includes(b.brand)
        );
        signals.push({
            id: "url.homograph_lookalike",
            severity: "high",
            message: matchedBrand
                ? `The domain uses confusable Unicode characters resembling "${matchedBrand.brand}".`
                : "The domain uses confusable non-Latin Unicode characters (homograph risk).",
            points: 25,
            category: "url",
            evidence: {
                hostname,
                unicodeHost,
                matchedBrand: matchedBrand ? matchedBrand.brand : null
            }
        });
    }

    // 2. Brand typosquatting (edit distance 1 or brand+lure combo on non-brand domain)
    if (!isIp && registrableDomain && sld) {
        const skeletonSld = toConfusableSkeleton(sld);
        const skeletonSub = toConfusableSkeleton(subdomain);
        let typoMatch = null;

        for (const entry of PROTECTED_BRANDS) {
            if (isOwnedByBrand(registrableDomain, entry)) {
                typoMatch = null;
                break;
            }
            const brand = entry.brand;
            // Homoglyph / digit-substitution exact skeleton match (e.g. app1e, paypa1, g00gle)
            if (sld.toLowerCase() !== brand && skeletonSld === brand) {
                typoMatch = { brand, mechanism: "homoglyph_substitution" };
                break;
            }
            // Raw Levenshtein-1 on longer brands (>= 7 chars) avoids false positives on short dictionary words (apply, phase, chose, cease)
            if (brand.length >= 7 && skeletonSld !== brand && levenshtein(skeletonSld, brand) === 1) {
                typoMatch = { brand, mechanism: "typosquat_sld" };
                break;
            }
            // Brand keyword embedded with hyphen or lure in SLD or subdomain (e.g. paypal-verify.example)
            if (
                (skeletonSld.includes(`${brand}-`) || skeletonSld.includes(`-${brand}`) ||
                 skeletonSub.includes(`${brand}-`) || skeletonSub.includes(`-${brand}`) ||
                 (skeletonSld.includes(brand) && /(login|verify|secure|auth|account|support)/.test(skeletonSld)))
            ) {
                typoMatch = { brand, mechanism: "brand_lure" };
                break;
            }
        }

        if (typoMatch) {
            signals.push({
                id: "url.brand_typosquatting",
                severity: "high",
                message: `The hostname appears to impersonate or typosquat the "${typoMatch.brand}" brand.`,
                points: 20,
                category: "url",
                evidence: {
                    registrableDomain,
                    matchedBrand: typoMatch.brand,
                    mechanism: typoMatch.mechanism
                }
            });
        }
    }

    // 3. Suspicious URL structure (excessive length, excessive hyphens in domain)
    const fullHref = parsedUrl.href || "";
    const hyphenCount = (sld.match(/-/g) || []).length;
    if (fullHref.length > 160 || hyphenCount >= 4) {
        signals.push({
            id: "url.suspicious_structure",
            severity: "warning",
            message: "The URL exhibits unusual structural complexity (excessive length or hyphenated domain).",
            points: 10,
            category: "url",
            evidence: {
                urlLength: fullHref.length,
                sldHyphenCount: hyphenCount
            }
        });
    }

    // 4. Suspicious path (executable/installer download lures)
    const pathnameLower = (parsedUrl.pathname || "").toLowerCase();
    const matchedExt = SUSPICIOUS_EXTENSIONS.find((ext) => pathnameLower.endsWith(ext));
    if (matchedExt) {
        signals.push({
            id: "url.suspicious_path",
            severity: "warning",
            message: `The URL path points directly to an executable or installer file (${matchedExt}).`,
            points: 15,
            category: "url",
            evidence: {
                extension: matchedExt
            }
        });
    }

    // 5. Suspicious query (open redirect parameters)
    const searchLower = (parsedUrl.search || "").toLowerCase();
    if (searchLower && OPEN_REDIRECT_PARAM_REGEX.test(searchLower)) {
        signals.push({
            id: "url.suspicious_query",
            severity: "warning",
            message: "The URL query string contains an embedded external redirect target parameter.",
            points: 10,
            category: "url",
            evidence: {
                openRedirectParamDetected: true
            }
        });
    }

    // 6. Credential lure patterns (only when not a known brand domain AND combined with suspicious context or explicit phishing tokens)
    const pathAndQuery = `${pathnameLower}${searchLower}`;
    const isKnownBrandDomain = PROTECTED_BRANDS.some((b) => isOwnedByBrand(registrableDomain, b));
    const matchedCredKeyword = CREDENTIAL_KEYWORDS.find((kw) => pathAndQuery.includes(kw));
    if (matchedCredKeyword && !isKnownBrandDomain) {
        const hasCorroboratingSuspicion =
            isIp ||
            parsedUrl.protocol === "http:" ||
            hostname.includes("xn--") ||
            hyphenCount >= 2 ||
            signals.length > 0;

        if (hasCorroboratingSuspicion || matchedCredKeyword === "webscr" || matchedCredKeyword === "cmd=_login") {
            signals.push({
                id: "url.credential_lure",
                severity: "warning",
                message: `The URL contains credential-related path/query patterns ("${matchedCredKeyword}") alongside suspicious host indicators.`,
                points: 10,
                category: "url",
                evidence: {
                    keyword: matchedCredKeyword
                }
            });
        }
    }

    return signals;
}
