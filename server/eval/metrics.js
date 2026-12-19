function safeDivide(numerator, denominator) {
    return denominator === 0 ? 0 : numerator / denominator;
}

export function computeBinaryMetrics(predictions) {
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    for (const item of predictions) {
        const actualMalicious = item.actual === "malicious";
        const predictedMalicious = item.predicted === "malicious";

        if (actualMalicious && predictedMalicious) tp += 1;
        else if (!actualMalicious && predictedMalicious) fp += 1;
        else if (!actualMalicious && !predictedMalicious) tn += 1;
        else fn += 1;
    }

    const total = tp + fp + tn + fn;
    const precision = safeDivide(tp, tp + fp);
    const recall = safeDivide(tp, tp + fn);
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    const falsePositiveRate = safeDivide(fp, fp + tn);
    const accuracy = safeDivide(tp + tn, total);

    return {
        total,
        positives: tp + fn,
        negatives: tn + fp,
        confusionMatrix: { tp, fp, tn, fn },
        precision: Number(precision.toFixed(4)),
        recall: Number(recall.toFixed(4)),
        f1: Number(f1.toFixed(4)),
        falsePositiveRate: Number(falsePositiveRate.toFixed(4)),
        accuracy: Number(accuracy.toFixed(4))
    };
}

export function computePostureMetrics(predictions) {
    const distribution = {
        STRONG: 0,
        MODERATE: 0,
        WEAK: 0,
        NOT_APPLICABLE: 0,
        UNKNOWN: 0
    };

    let evaluatedWithGroundTruth = 0;
    let exactMatches = 0;

    for (const item of predictions) {
        const predicted = item.predictedPosture || "UNKNOWN";
        if (Object.prototype.hasOwnProperty.call(distribution, predicted)) {
            distribution[predicted] += 1;
        }
        if (item.expectedPosture) {
            evaluatedWithGroundTruth += 1;
            if (predicted === item.expectedPosture) {
                exactMatches += 1;
            }
        }
    }

    return {
        total: predictions.length,
        distribution,
        evaluatedWithGroundTruth,
        exactMatches,
        accuracy: evaluatedWithGroundTruth > 0
            ? Number((exactMatches / evaluatedWithGroundTruth).toFixed(4))
            : null
    };
}

export function computeSignalMetrics(recordsWithSignals) {
    const totalMalicious = recordsWithSignals.filter((r) => r.actual === "malicious").length;
    const totalBenign = recordsWithSignals.filter((r) => r.actual === "benign").length;
    const stats = new Map();

    for (const record of recordsWithSignals) {
        const uniqueIds = new Set(
            (record.signals || [])
                .map((s) => s?.id)
                .filter(Boolean)
        );
        for (const id of uniqueIds) {
            if (!stats.has(id)) {
                stats.set(id, { signalId: id, maliciousTriggers: 0, benignTriggers: 0 });
            }
            const entry = stats.get(id);
            if (record.actual === "malicious") entry.maliciousTriggers += 1;
            else entry.benignTriggers += 1;
        }
    }

    const results = [];
    for (const entry of stats.values()) {
        const triggerCount = entry.maliciousTriggers + entry.benignTriggers;
        const precision = safeDivide(entry.maliciousTriggers, triggerCount);
        const recall = safeDivide(entry.maliciousTriggers, totalMalicious);
        const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
        const falsePositiveRate = safeDivide(entry.benignTriggers, totalBenign);

        results.push({
            signalId: entry.signalId,
            triggerCount,
            maliciousTriggers: entry.maliciousTriggers,
            benignTriggers: entry.benignTriggers,
            precision: Number(precision.toFixed(4)),
            recall: Number(recall.toFixed(4)),
            f1: Number(f1.toFixed(4)),
            falsePositiveRate: Number(falsePositiveRate.toFixed(4))
        });
    }

    results.sort((a, b) => b.triggerCount - a.triggerCount || a.signalId.localeCompare(b.signalId));
    return results;
}
