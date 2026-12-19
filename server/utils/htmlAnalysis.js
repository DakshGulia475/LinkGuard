import { parse as parseDomain } from "tldts";

function getRegistrableDomain(urlString) {
    try {
        const host = new URL(urlString).hostname.replace(/^\[|\]$/g, "").toLowerCase();
        const tld = parseDomain(host, { allowPrivateDomains: false });
        return tld.domain || host;
    } catch {
        return null;
    }
}

function extractAttr(tag, attrName) {
    const regex = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
    const match = tag.match(regex);
    return match ? (match[1] ?? match[2] ?? match[3] ?? "").trim() : null;
}

/**
 * Performs strictly static, bounded HTML inspection without executing JavaScript
 * or loading any external resources.
 */
export function analyzeHtmlContent(htmlBody, pageUrl) {
    if (!htmlBody || typeof htmlBody !== "string") {
        return null;
    }

    const pageDomain = getRegistrableDomain(pageUrl);
    let pageProtocol = "https:";
    try {
        pageProtocol = new URL(pageUrl).protocol;
    } catch {
        // default
    }

    // 1. Password input fields
    const inputTags = htmlBody.match(/<input\b[^>]*>/gi) || [];
    let passwordFieldCount = 0;
    for (const tag of inputTags) {
        const typeVal = extractAttr(tag, "type");
        if (typeVal && typeVal.toLowerCase() === "password") {
            passwordFieldCount += 1;
        }
    }

    // 2. Form actions (cross-origin, insecure downgrade, or javascript/data URI)
    const formTags = htmlBody.match(/<form\b[^>]*>/gi) || [];
    const formActions = [];
    let hasCrossOriginForm = false;
    let hasInsecureFormAction = false;
    let hasSuspiciousFormScheme = false;

    for (const tag of formTags) {
        const action = extractAttr(tag, "action");
        if (!action) continue;

        if (/^(javascript|data):/i.test(action)) {
            hasSuspiciousFormScheme = true;
            formActions.push({ action: action.split(":")[0] + ":[redacted]", crossOrigin: false, insecure: false, suspiciousScheme: true });
            continue;
        }

        try {
            const resolved = new URL(action, pageUrl);
            const actionDomain = getRegistrableDomain(resolved.href);
            const crossOrigin = Boolean(pageDomain && actionDomain && actionDomain !== pageDomain);
            const insecure = pageProtocol === "https:" && resolved.protocol === "http:";
            if (crossOrigin) hasCrossOriginForm = true;
            if (insecure) hasInsecureFormAction = true;
            formActions.push({
                actionHost: resolved.hostname,
                crossOrigin,
                insecure,
                suspiciousScheme: false
            });
        } catch {
            // ignore unparseable action
        }
    }

    // 3. Meta refresh redirects
    const metaTags = htmlBody.match(/<meta\b[^>]*>/gi) || [];
    const metaRefreshes = [];
    let hasExternalMetaRefresh = false;
    for (const tag of metaTags) {
        const httpEquiv = extractAttr(tag, "http-equiv");
        if (!httpEquiv || httpEquiv.toLowerCase() !== "refresh") continue;
        const content = extractAttr(tag, "content") || "";
        const urlMatch = content.match(/url\s*=\s*['"]?([^'">\s]+)/i);
        if (urlMatch && urlMatch[1]) {
            const target = urlMatch[1];
            try {
                const resolved = new URL(target, pageUrl);
                const targetDomain = getRegistrableDomain(resolved.href);
                const isExternal = Boolean(pageDomain && targetDomain && targetDomain !== pageDomain);
                if (isExternal) hasExternalMetaRefresh = true;
                metaRefreshes.push({ targetHost: resolved.hostname, external: isExternal });
            } catch {
                metaRefreshes.push({ targetHost: null, external: false });
            }
        }
    }

    // 4. Suspicious static HTML/script obfuscation or hidden iframe patterns
    const hasHiddenIframe = /<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0)/i.test(htmlBody);
    const hasObfuscatedScript = /(?:eval\s*\(\s*atob\s*\(|document\.write\s*\(\s*unescape\s*\()/i.test(htmlBody);

    return {
        inspected: true,
        passwordFieldCount,
        formCount: formTags.length,
        hasCrossOriginForm,
        hasInsecureFormAction,
        hasSuspiciousFormScheme,
        hasExternalMetaRefresh,
        hasHiddenIframe,
        hasObfuscatedScript,
        formActions: formActions.slice(0, 10),
        metaRefreshes: metaRefreshes.slice(0, 5)
    };
}
