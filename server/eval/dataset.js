import { parse as parseDomain } from "tldts";

const VALID_LABELS = new Set(["malicious", "benign"]);
const VALID_SPLITS = new Set(["train", "val", "test"]);
const VALID_POSTURES = new Set(["STRONG", "MODERATE", "WEAK", "NOT_APPLICABLE", "UNKNOWN"]);

/**
 * Derives a leakage-safe group key for a dataset sample.
 * Samples sharing a campaignId, explicit groupKey, or registrable domain
 * are grouped together so they never split across train/val/test.
 */
export function deriveGroupKey(sample) {
    if (typeof sample?.groupKey === "string" && sample.groupKey.trim()) {
        return sample.groupKey.trim().toLowerCase();
    }
    if (typeof sample?.campaignId === "string" && sample.campaignId.trim()) {
        return `campaign:${sample.campaignId.trim().toLowerCase()}`;
    }
    try {
        const parsedUrl = new URL(sample.url);
        const host = parsedUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase();
        const tld = parseDomain(host, { allowPrivateDomains: false });
        if (tld.domain) {
            return `domain:${tld.domain}`;
        }
        return `host:${host}`;
    } catch {
        return `id:${sample?.id || "unknown"}`;
    }
}

export function validateDataset(dataset) {
    const errors = [];

    if (!dataset || typeof dataset !== "object") {
        return { valid: false, errors: ["Dataset must be a JSON object."] };
    }

    if (typeof dataset.datasetVersion !== "string" || !dataset.datasetVersion.trim()) {
        errors.push("datasetVersion must be a non-empty string.");
    }

    if (!Array.isArray(dataset.samples) || dataset.samples.length === 0) {
        errors.push("samples must be a non-empty array.");
        return { valid: false, errors };
    }

    const seenIds = new Set();
    dataset.samples.forEach((sample, idx) => {
        const prefix = `samples[${idx}]`;
        if (!sample || typeof sample !== "object") {
            errors.push(`${prefix} must be an object.`);
            return;
        }
        if (typeof sample.id !== "string" || !sample.id.trim()) {
            errors.push(`${prefix}.id must be a non-empty string.`);
        } else if (seenIds.has(sample.id)) {
            errors.push(`${prefix}.id "${sample.id}" is duplicated.`);
        } else {
            seenIds.add(sample.id);
        }

        if (typeof sample.url !== "string" || !sample.url.trim()) {
            errors.push(`${prefix}.url must be a non-empty string.`);
        }

        if (!VALID_LABELS.has(sample.label)) {
            errors.push(`${prefix}.label must be "malicious" or "benign".`);
        }

        if (sample.split !== undefined && !VALID_SPLITS.has(sample.split)) {
            errors.push(`${prefix}.split must be one of train, val, test.`);
        }

        if (sample.expectedPosture !== undefined && !VALID_POSTURES.has(sample.expectedPosture)) {
            errors.push(`${prefix}.expectedPosture must be a valid Security Posture value.`);
        }
    });

    return {
        valid: errors.length === 0,
        errors
    };
}

function mulberry32(seed) {
    let a = seed >>> 0;
    return function next() {
        a |= 0;
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

/**
 * Deterministically splits samples into train/val/test by groupKey so correlated
 * domains/campaigns never leak across splits.
 */
export function groupAwareSplit(
    samples,
    { ratios = { train: 0.7, val: 0.15, test: 0.15 }, seed = 42 } = {}
) {
    const totalRatio = (ratios.train || 0) + (ratios.val || 0) + (ratios.test || 0);
    if (Math.abs(totalRatio - 1) > 1e-6) {
        throw new Error("Split ratios must sum to 1.0");
    }

    const groupsMap = new Map();
    for (const sample of samples) {
        const key = deriveGroupKey(sample);
        if (!groupsMap.has(key)) {
            groupsMap.set(key, []);
        }
        groupsMap.get(key).push({ ...sample, groupKey: key });
    }

    const rng = mulberry32(seed);
    const groups = Array.from(groupsMap.entries()).map(([key, items]) => ({
        key,
        items,
        size: items.length,
        maliciousCount: items.filter((s) => s.label === "malicious").length,
        tieBreaker: rng()
    }));

    // Sort largest groups first, with deterministic PRNG tie-breaking
    groups.sort((a, b) => b.size - a.size || a.tieBreaker - b.tieBreaker);

    const totalCount = samples.length;
    const targets = {
        train: totalCount * ratios.train,
        val: totalCount * ratios.val,
        test: totalCount * ratios.test
    };

    const buckets = {
        train: [],
        val: [],
        test: []
    };

    const splitNames = ["train", "val", "test"];
    for (const group of groups) {
        // Choose the split with the largest remaining deficit ratio
        let bestSplit = "train";
        let bestScore = -Infinity;
        for (const name of splitNames) {
            if (ratios[name] <= 0) continue;
            const deficit = (targets[name] - buckets[name].length) / Math.max(1, targets[name]);
            if (deficit > bestScore) {
                bestScore = deficit;
                bestSplit = name;
            }
        }
        for (const item of group.items) {
            buckets[bestSplit].push({ ...item, split: bestSplit });
        }
    }

    return buckets;
}

export function assertNoGroupLeakage(splits) {
    const seen = new Map();
    for (const [splitName, items] of Object.entries(splits)) {
        for (const item of items) {
            const key = deriveGroupKey(item);
            const prev = seen.get(key);
            if (prev && prev !== splitName) {
                throw new Error(`Data leakage detected: groupKey "${key}" appears in both "${prev}" and "${splitName}".`);
            }
            seen.set(key, splitName);
        }
    }
    return true;
}
