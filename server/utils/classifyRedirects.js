import net from "node:net";
import ipaddr from "ipaddr.js";
import { parse as parseDomain } from "tldts";
import isPublicIp from "./isPublicIp.js";
import { isShortenerHostname } from "./shorteners.js";

const REDIRECT_SCORE_CAP = 40;
const EXCESSIVE_SAME_DOMAIN_THRESHOLD = 3;

function normalizeIp(ip) {
    if (!ip || net.isIP(ip) === 0) return null;
    try {
        return ipaddr.process(ip).toNormalizedString();
    } catch {
        return ip;
    }
}

export function extractHostInfo(urlString) {
    try {
        const parsed = new URL(urlString);
        const rawHost = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
        const protocol = parsed.protocol;
        const isIp = net.isIP(rawHost) !== 0;

        if (isIp) {
            return {
                url: parsed.href,
                protocol,
                hostname: rawHost,
                normalizedIp: normalizeIp(rawHost),
                isIp: true,
                isPublicIp: isPublicIp(rawHost),
                registrableDomain: null,
                subdomain: "",
                isIcann: null
            };
        }

        const tld = parseDomain(rawHost, { allowPrivateDomains: false });
        return {
            url: parsed.href,
            protocol,
            hostname: rawHost,
            normalizedIp: null,
            isIp: false,
            isPublicIp: null,
            registrableDomain: tld.domain || null,
            subdomain: tld.subdomain || "",
            isIcann: tld.isIcann
        };
    } catch {
        return null;
    }
}

export function classifyHostTransition(fromInfo, toInfo, isBlockedTarget = false) {
    if (isBlockedTarget || (toInfo.isIp && !toInfo.isPublicIp)) {
        return "prohibited_destination";
    }

    if (fromInfo.isIp && toInfo.isIp) {
        return fromInfo.normalizedIp === toInfo.normalizedIp
            ? "same_public_ip"
            : "different_public_ip";
    }

    if (!fromInfo.isIp && toInfo.isIp) {
        return "domain_to_ip";
    }

    if (fromInfo.isIp && !toInfo.isIp) {
        return "ip_to_domain";
    }

    if (fromInfo.registrableDomain && toInfo.registrableDomain) {
        return fromInfo.registrableDomain === toInfo.registrableDomain
            ? "same_domain"
            : "cross_domain";
    }

    // Unavailable registrable domain: treat different hostnames conservatively as cross-domain.
    return fromInfo.hostname === toInfo.hostname
        ? "same_domain"
        : "cross_domain";
}

function getEntityKey(info) {
    if (!info) return null;
    if (info.isIp) return `ip:${info.normalizedIp || info.hostname}`;
    if (info.registrableDomain) return `domain:${info.registrableDomain}`;
    return `host:${info.hostname}`;
}

export function analyzeRedirects({
    initialUrl,
    redirectChain = [],
    hopTelemetry = [],
    inspectionError = null
}) {
    const transitions = [];
    const signals = [];
    const counts = {
        totalTransitions: 0,
        sameDomain: 0,
        crossDomain: 0,
        domainToIp: 0,
        ipToDomain: 0,
        samePublicIp: 0,
        differentPublicIp: 0,
        prohibitedDestination: 0,
        downgrades: 0,
        upgrades: 0,
        exemptedShortenerTransitions: 0
    };

    const initialInfo = extractHostInfo(initialUrl);
    const startsOnShortener = Boolean(initialInfo && !initialInfo.isIp && isShortenerHostname(initialInfo.hostname));

    // Build effective redirect edge list from redirectChain, plus any blocked final hop
    // or loop/limit terminal hop recorded in hopTelemetry.
    const edges = [];

    for (let i = 0; i < redirectChain.length; i++) {
        const hop = redirectChain[i];
        const telemetryEntry = hopTelemetry[i];
        const nextTelemetry = hopTelemetry[i + 1];
        const blockedBySsrf = Boolean(
            (nextTelemetry && nextTelemetry.failureCategory === "SSRF_BLOCKED") ||
            (i === redirectChain.length - 1 &&
                inspectionError?.code === "DESTINATION_PROHIBITED" &&
                inspectionError?.blockedUrl &&
                hop.to === inspectionError.blockedUrl)
        );

        edges.push({
            index: i,
            statusCode: hop.statusCode,
            from: hop.from,
            to: hop.to,
            fromContacted: telemetryEntry ? telemetryEntry.destinationContacted : true,
            blockedTarget: blockedBySsrf
        });
    }

    // If redirectChain didn't include a final blockedUrl or loop hop that hopTelemetry observed:
    if (
        inspectionError?.code === "DESTINATION_PROHIBITED" &&
        inspectionError?.blockedUrl &&
        !edges.some(e => e.to === inspectionError.blockedUrl)
    ) {
        const lastFrom = redirectChain.length > 0
            ? redirectChain[redirectChain.length - 1].to
            : initialUrl;
        if (lastFrom && lastFrom !== inspectionError.blockedUrl) {
            edges.push({
                index: edges.length,
                statusCode: hopTelemetry[Math.max(0, hopTelemetry.length - 2)]?.redirectStatus ?? 302,
                from: lastFrom,
                to: inspectionError.blockedUrl,
                fromContacted: true,
                blockedTarget: true
            });
        }
    }

    const isLoop = inspectionError?.code === "REDIRECT_LOOP" ||
        hopTelemetry.some(h => h.failureCategory === "REDIRECT_LOOP");
    const isLimitExceeded = inspectionError?.code === "REDIRECT_LIMIT" ||
        hopTelemetry.some(h => h.failureCategory === "REDIRECT_LIMIT");

    const visitedEntities = new Set();
    if (initialInfo) {
        visitedEntities.add(getEntityKey(initialInfo));
    }

    const scoredSignals = new Set();
    const distinctCrossDomainEntities = new Set();
    let hasCrossDomainRevisit = false;
    let sameDomainHopCount = 0;
    let rawRedirectScore = 0;

    function addRedirectSignal(id, severity, message, evidence, points, dedupKey = null) {
        const fullKey = dedupKey ? `${id}:${dedupKey}` : id;
        if (dedupKey && scoredSignals.has(fullKey)) {
            return;
        }
        if (dedupKey) {
            scoredSignals.add(fullKey);
        }

        rawRedirectScore += points;
        signals.push({
            id,
            severity,
            message,
            points,
            category: "redirects",
            evidence
        });
    }

    for (const edge of edges) {
        const fromInfo = extractHostInfo(edge.from);
        const toInfo = extractHostInfo(edge.to);
        if (!fromInfo || !toInfo) {
            continue;
        }

        const transitionType = classifyHostTransition(fromInfo, toInfo, edge.blockedTarget);
        const rawDowngrade = fromInfo.protocol === "https:" && toInfo.protocol === "http:";
        const isDowngrade = !edge.blockedTarget && rawDowngrade;
        const isUpgrade = !edge.blockedTarget && fromInfo.protocol === "http:" && toInfo.protocol === "https:";
        const protocolChange = rawDowngrade ? "downgrade" : isUpgrade ? "upgrade" : "same_protocol";

        const isExemptShortenerTransition = Boolean(
            edge.index === 0 &&
            startsOnShortener &&
            !edge.blockedTarget &&
            !isDowngrade &&
            transitionType === "cross_domain"
        );

        counts.totalTransitions += 1;
        if (transitionType === "same_domain") counts.sameDomain += 1;
        if (transitionType === "cross_domain") counts.crossDomain += 1;
        if (transitionType === "domain_to_ip") counts.domainToIp += 1;
        if (transitionType === "ip_to_domain") counts.ipToDomain += 1;
        if (transitionType === "same_public_ip") counts.samePublicIp += 1;
        if (transitionType === "different_public_ip") counts.differentPublicIp += 1;
        if (transitionType === "prohibited_destination") counts.prohibitedDestination += 1;
        if (isDowngrade) counts.downgrades += 1;
        if (isUpgrade) counts.upgrades += 1;
        if (isExemptShortenerTransition) counts.exemptedShortenerTransitions += 1;

        const targetKey = getEntityKey(toInfo);
        const alreadyVisitedTarget = targetKey ? visitedEntities.has(targetKey) : false;

        let pointsAwarded = 0;
        let signalId = null;

        if (transitionType === "prohibited_destination") {
            signalId = "redirect.private_target";
            addRedirectSignal(
                "redirect.private_target",
                "high",
                "Inspection blocked a redirect to a prohibited private or internal destination without contacting it.",
                {
                    fromHost: fromInfo.hostname,
                    toHost: toInfo.hostname,
                    blockedUrl: toInfo.url,
                    statusCode: edge.statusCode,
                    transitionType,
                    protocolChange
                },
                0,
                toInfo.url
            );
        } else {
            if (isDowngrade) {
                if (transitionType === "same_domain" || transitionType === "same_public_ip") {
                    signalId = "redirect.same_domain_downgrade";
                    addRedirectSignal(
                        "redirect.same_domain_downgrade",
                        "warning",
                        "A same-domain redirect downgraded HTTPS to unencrypted HTTP. This weakens transport security posture.",
                        {
                            fromHost: fromInfo.hostname,
                            toHost: toInfo.hostname,
                            statusCode: edge.statusCode,
                            transitionType,
                            protocolChange
                        },
                        0,
                        `${fromInfo.hostname}->${toInfo.hostname}`
                    );
                } else {
                    signalId = "redirect.cross_domain_downgrade";
                    const dedupKey = `${getEntityKey(fromInfo)}->${targetKey}`;
                    if (!scoredSignals.has(`${signalId}:${dedupKey}`)) {
                        pointsAwarded += 15;
                    }
                    addRedirectSignal(
                        "redirect.cross_domain_downgrade",
                        "high",
                        "A cross-origin redirect downgraded HTTPS to unencrypted HTTP.",
                        {
                            fromHost: fromInfo.hostname,
                            toHost: toInfo.hostname,
                            statusCode: edge.statusCode,
                            transitionType,
                            protocolChange
                        },
                        15,
                        dedupKey
                    );
                }
            }

            if (transitionType === "domain_to_ip") {
                const ipSig = "redirect.domain_to_ip";
                signalId = signalId ? `${signalId}+${ipSig}` : ipSig;
                if (!scoredSignals.has(`${ipSig}:${targetKey}`)) {
                    pointsAwarded += 15;
                }
                addRedirectSignal(
                    ipSig,
                    "high",
                    "A domain redirected directly to a public IP address instead of a domain name.",
                    {
                        fromHost: fromInfo.hostname,
                        toHost: toInfo.hostname,
                        statusCode: edge.statusCode,
                        transitionType,
                        protocolChange
                    },
                    15,
                    targetKey
                );
            } else if (transitionType === "ip_to_domain") {
                const domSig = "redirect.ip_to_domain";
                signalId = signalId ? `${signalId}+${domSig}` : domSig;
                if (!scoredSignals.has(`${domSig}:${targetKey}`)) {
                    pointsAwarded += 10;
                }
                addRedirectSignal(
                    domSig,
                    "warning",
                    "A public IP address redirected to a domain name.",
                    {
                        fromHost: fromInfo.hostname,
                        toHost: toInfo.hostname,
                        statusCode: edge.statusCode,
                        transitionType,
                        protocolChange
                    },
                    10,
                    targetKey
                );
            } else if (!isDowngrade && (transitionType === "same_domain" || transitionType === "same_public_ip")) {
                sameDomainHopCount += 1;
            } else if (!isDowngrade && (transitionType === "cross_domain" || transitionType === "different_public_ip")) {
                if (isExemptShortenerTransition) {
                    signalId = "redirect.shortener_handoff";
                    addRedirectSignal(
                        "redirect.shortener_handoff",
                        "info",
                        "The URL shortener redirected to its destination domain. Initial shortener handoffs are exempt from cross-domain threat scoring.",
                        {
                            fromHost: fromInfo.hostname,
                            toHost: toInfo.hostname,
                            statusCode: edge.statusCode,
                            transitionType,
                            protocolChange,
                            exemptedShortenerTransition: true
                        },
                        0,
                        targetKey
                    );
                } else {
                    distinctCrossDomainEntities.add(targetKey);
                    if (alreadyVisitedTarget) {
                        hasCrossDomainRevisit = true;
                    } else {
                        signalId = "redirect.cross_domain";
                        if (!scoredSignals.has(`${signalId}:${targetKey}`)) {
                            pointsAwarded = 10;
                        }
                        addRedirectSignal(
                            "redirect.cross_domain",
                            "warning",
                            "A redirect crossed to a different registrable domain or public IP.",
                            {
                                fromHost: fromInfo.hostname,
                                toHost: toInfo.hostname,
                                fromDomain: fromInfo.registrableDomain || fromInfo.normalizedIp,
                                toDomain: toInfo.registrableDomain || toInfo.normalizedIp,
                                statusCode: edge.statusCode,
                                transitionType,
                                protocolChange
                            },
                            10,
                            targetKey
                        );
                    }
                }
            }
        }

        if (isUpgrade) {
            signals.push({
                id: "redirect.protocol_upgrade",
                severity: "info",
                message: "A redirect upgraded the connection from HTTP to HTTPS; note that the initial HTTP hop was still contacted.",
                points: 0,
                category: "redirects",
                evidence: {
                    fromHost: fromInfo.hostname,
                    toHost: toInfo.hostname,
                    statusCode: edge.statusCode
                }
            });
        }

        if (targetKey && !edge.blockedTarget) {
            visitedEntities.add(targetKey);
        }

        transitions.push({
            hopIndex: edge.index,
            statusCode: edge.statusCode,
            from: fromInfo.url,
            to: toInfo.url,
            fromHost: fromInfo.hostname,
            toHost: toInfo.hostname,
            fromDomain: fromInfo.registrableDomain || fromInfo.normalizedIp || fromInfo.hostname,
            toDomain: toInfo.registrableDomain || toInfo.normalizedIp || toInfo.hostname,
            fromProtocol: fromInfo.protocol,
            toProtocol: toInfo.protocol,
            transitionType,
            protocolChange,
            isDowngrade,
            isUpgrade,
            exemptedShortenerTransition: isExemptShortenerTransition,
            repeatedTargetSkipped: !isExemptShortenerTransition && !isDowngrade && (transitionType === "cross_domain" || transitionType === "different_public_ip") && alreadyVisitedTarget,
            signalId,
            pointsAwarded
        });
    }

    // Aggregate chain signals without double-counting the same redirect event.
    const nonExemptCrossDomainTransitions = transitions.filter(
        t =>
            !t.exemptedShortenerTransition &&
            (t.transitionType === "cross_domain" ||
                t.transitionType === "domain_to_ip" ||
                t.transitionType === "ip_to_domain" ||
                t.transitionType === "different_public_ip")
    );

    const hasSuspiciousChain =
        isLoop ||
        isLimitExceeded ||
        hasCrossDomainRevisit ||
        distinctCrossDomainEntities.size >= 3 ||
        (transitions.length >= 3 && nonExemptCrossDomainTransitions.length >= 2);

    if (hasSuspiciousChain) {
        addRedirectSignal(
            "redirect.suspicious_chain",
            "high",
            isLoop
                ? "The redirect chain entered a loop."
                : isLimitExceeded
                    ? "The redirect chain exceeded the maximum allowed hop limit."
                    : "The redirect chain exhibited multi-hop cross-origin bouncing or excessive external hops.",
            {
                redirectCount: transitions.length,
                isLoop,
                isLimitExceeded,
                hasCrossDomainRevisit,
                distinctExternalTargets: distinctCrossDomainEntities.size
            },
            15
        );
    } else if (sameDomainHopCount >= EXCESSIVE_SAME_DOMAIN_THRESHOLD) {
        addRedirectSignal(
            "redirect.excessive_same_domain_hops",
            "warning",
            `The URL passed through ${sameDomainHopCount} same-domain redirect hops, which exceeds normal navigation expectations.`,
            {
                sameDomainHopCount,
                threshold: EXCESSIVE_SAME_DOMAIN_THRESHOLD
            },
            15
        );
    }

    if (transitions.length > 1) {
        signals.push({
            id: "redirect.multiple",
            severity: "info",
            message: "The URL passed through multiple redirects.",
            points: 0,
            category: "redirects",
            evidence: { redirectCount: transitions.length }
        });
    }

    const cappedRedirectScore = Math.min(REDIRECT_SCORE_CAP, rawRedirectScore);

    return {
        transitions,
        counts,
        signals,
        rawRedirectScore,
        cappedRedirectScore,
        redirectCapApplied: rawRedirectScore > REDIRECT_SCORE_CAP,
        redirectCap: REDIRECT_SCORE_CAP,
        hasDowngrade: counts.downgrades > 0,
        hasUpgrade: counts.upgrades > 0
    };
}

export { REDIRECT_SCORE_CAP, EXCESSIVE_SAME_DOMAIN_THRESHOLD };
export default analyzeRedirects;
