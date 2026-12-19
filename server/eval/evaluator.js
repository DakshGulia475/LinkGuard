import generateRiskReport from "../utils/generateRiskReport.js";
import { validateDataset, deriveGroupKey } from "./dataset.js";
import { computeBinaryMetrics, computePostureMetrics, computeSignalMetrics } from "./metrics.js";

/**
 * Default rule-based detector adapter for LinkGuard.
 * Runs completely offline using sample.url and optional offline fixtures
 * (sample.inspection, sample.inspectionError, sample.context).
 */
export async function ruleBasedDetector(sample, options = {}) {
    const unknownAs = options.unknownAs === "malicious" ? "malicious" : "benign";
    const threshold = typeof options.threshold === "number" ? options.threshold : 25;

    const report = generateRiskReport(
        sample.url,
        sample.inspection ?? null,
        sample.inspectionError ?? null,
        sample.context ?? {}
    );

    const threatScore = report.assessment.threatScore;
    const threatRisk = report.assessment.threatRisk;

    let predictedLabel;
    if (threatRisk === "UNKNOWN") {
        predictedLabel = threatScore >= threshold ? "malicious" : unknownAs;
    } else {
        predictedLabel = threatScore >= threshold ? "malicious" : "benign";
    }

    const allSignals = [
        ...(report.signals?.url || []),
        ...(report.signals?.redirects || []),
        ...(report.signals?.tls || []),
        ...(report.signals?.http || []),
        ...(report.signals?.reputation || []),
        ...(report.signals?.domain || []),
        ...(report.signals?.html || [])
    ];

    return {
        predictedLabel,
        threatScore,
        threatRisk,
        securityPosture: report.assessment.securityPosture,
        inspectionConfidence: report.assessment.inspectionConfidence,
        policyStatus: report.assessment.policyStatus,
        signals: allSignals
    };
}

/**
 * Evaluates any detector (rule-based or future ML model) against a versioned offline dataset.
 * Never fetches or visits URLs over the network.
 */
export async function evaluateDetector({
    dataset,
    detector = ruleBasedDetector,
    detectorName = "linkguard-rule-engine",
    split = "all",
    detectorOptions = {}
}) {
    const validation = validateDataset(dataset);
    if (!validation.valid) {
        throw new Error(`Invalid evaluation dataset: ${validation.errors.join(" ")}`);
    }

    const selectedSamples = split === "all"
        ? dataset.samples
        : dataset.samples.filter((s) => s.split === split);

    const predictions = [];
    const recordsWithSignals = [];
    const misclassifications = [];
    const threatRiskDistribution = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0, UNKNOWN: 0 };

    for (const sample of selectedSamples) {
        const result = await detector(sample, detectorOptions);
        const risk = result.threatRisk || "UNKNOWN";
        if (Object.prototype.hasOwnProperty.call(threatRiskDistribution, risk)) {
            threatRiskDistribution[risk] += 1;
        }

        predictions.push({
            id: sample.id,
            url: sample.url,
            groupKey: deriveGroupKey(sample),
            actual: sample.label,
            predicted: result.predictedLabel,
            threatScore: result.threatScore ?? null,
            threatRisk: risk,
            predictedPosture: result.securityPosture || "UNKNOWN",
            expectedPosture: sample.expectedPosture || null
        });

        recordsWithSignals.push({
            id: sample.id,
            actual: sample.label,
            signals: result.signals || []
        });

        if (result.predictedLabel !== sample.label) {
            misclassifications.push({
                id: sample.id,
                url: sample.url,
                actual: sample.label,
                predicted: result.predictedLabel,
                threatScore: result.threatScore ?? null,
                threatRisk: risk,
                signalIds: (result.signals || []).map((s) => s.id)
            });
        }
    }

    const threatMetrics = computeBinaryMetrics(predictions);
    const postureEvaluation = computePostureMetrics(predictions);
    const signalEvaluation = computeSignalMetrics(recordsWithSignals);

    return {
        schemaVersion: 1,
        datasetVersion: dataset.datasetVersion,
        detectorName,
        split,
        evaluatedAt: new Date().toISOString(),
        offlineOnly: true,
        summary: {
            totalSamples: selectedSamples.length,
            threatRiskDistribution,
            misclassificationCount: misclassifications.length
        },
        threatMetrics,
        postureEvaluation,
        signalEvaluation,
        misclassifications
    };
}
