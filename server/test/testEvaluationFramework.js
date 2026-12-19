import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
    validateDataset,
    deriveGroupKey,
    groupAwareSplit,
    assertNoGroupLeakage
} from "../eval/dataset.js";
import {
    computeBinaryMetrics,
    computePostureMetrics,
    computeSignalMetrics
} from "../eval/metrics.js";
import { evaluateDetector, ruleBasedDetector } from "../eval/evaluator.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BENCHMARK_PATH = path.join(__dirname, "..", "eval", "datasets", "v1", "benchmark.json");

test("computeBinaryMetrics computes exact precision, recall, F1, FPR, accuracy, and confusion matrix", () => {
    const predictions = [
        { actual: "malicious", predicted: "malicious" }, // TP
        { actual: "malicious", predicted: "malicious" }, // TP
        { actual: "malicious", predicted: "benign" },    // FN
        { actual: "benign", predicted: "malicious" },    // FP
        { actual: "benign", predicted: "benign" },       // TN
        { actual: "benign", predicted: "benign" }        // TN
    ];

    const m = computeBinaryMetrics(predictions);
    assert.deepEqual(m.confusionMatrix, { tp: 2, fp: 1, tn: 2, fn: 1 });
    assert.equal(m.precision, Number((2 / 3).toFixed(4)));
    assert.equal(m.recall, Number((2 / 3).toFixed(4)));
    assert.equal(m.f1, Number((2 / 3).toFixed(4)));
    assert.equal(m.falsePositiveRate, Number((1 / 3).toFixed(4)));
    assert.equal(m.accuracy, Number((4 / 6).toFixed(4)));
});

test("computePostureMetrics evaluates security posture separately from threat classification", () => {
    const posture = computePostureMetrics([
        { expectedPosture: "STRONG", predictedPosture: "STRONG" },
        { expectedPosture: "WEAK", predictedPosture: "WEAK" },
        { expectedPosture: "MODERATE", predictedPosture: "WEAK" }
    ]);
    assert.equal(posture.exactMatches, 2);
    assert.equal(posture.evaluatedWithGroundTruth, 3);
    assert.equal(posture.accuracy, Number((2 / 3).toFixed(4)));
    assert.equal(posture.distribution.WEAK, 2);
});

test("computeSignalMetrics measures per-signal trigger counts and precision", () => {
    const signals = computeSignalMetrics([
        { actual: "malicious", signals: [{ id: "url.punycode" }, { id: "url.ip_host" }] },
        { actual: "benign", signals: [{ id: "url.punycode" }] }
    ]);
    const puny = signals.find((s) => s.signalId === "url.punycode");
    assert.ok(puny);
    assert.equal(puny.triggerCount, 2);
    assert.equal(puny.maliciousTriggers, 1);
    assert.equal(puny.benignTriggers, 1);
    assert.equal(puny.precision, 0.5);
    assert.equal(puny.recall, 1);
    assert.equal(puny.falsePositiveRate, 1);
});

test("groupAwareSplit prevents domain and campaign data leakage and is reproducible", () => {
    const samples = [
        { id: "1", url: "https://a.phish.com/1", label: "malicious" },
        { id: "2", url: "https://b.phish.com/2", label: "malicious" },
        { id: "3", url: "https://c.other.org/1", label: "malicious", campaignId: "camp-x" },
        { id: "4", url: "https://d.another.net/2", label: "malicious", campaignId: "camp-x" },
        { id: "5", url: "https://example.com/a", label: "benign" },
        { id: "6", url: "https://sub.example.com/b", label: "benign" },
        { id: "7", url: "https://mozilla.org/1", label: "benign" },
        { id: "8", url: "https://wikipedia.org/1", label: "benign" },
        { id: "9", url: "https://python.org/1", label: "benign" },
        { id: "10", url: "https://bad-site.org/1", label: "malicious" }
    ];

    assert.equal(deriveGroupKey(samples[0]), deriveGroupKey(samples[1]));
    assert.equal(deriveGroupKey(samples[2]), deriveGroupKey(samples[3]));

    const splitA = groupAwareSplit(samples, { seed: 123 });
    const splitB = groupAwareSplit(samples, { seed: 123 });

    assert.deepEqual(splitA, splitB);
    assert.equal(assertNoGroupLeakage(splitA), true);
});

test("validateDataset rejects malformed datasets", () => {
    const bad = validateDataset({ datasetVersion: "", samples: [{ id: "1", url: "", label: "unknown" }] });
    assert.equal(bad.valid, false);
    assert.ok(bad.errors.length >= 3);
});

test("evaluateDetector runs offline benchmark reproducibly and supports custom ML-style detectors", async () => {
    const raw = await fs.readFile(BENCHMARK_PATH, "utf8");
    const dataset = JSON.parse(raw);

    const report1 = await evaluateDetector({ dataset, detector: ruleBasedDetector });
    const report2 = await evaluateDetector({ dataset, detector: ruleBasedDetector });

    assert.equal(report1.offlineOnly, true);
    assert.equal(report1.datasetVersion, "1.0.0");
    assert.equal(report1.summary.totalSamples, dataset.samples.length);
    assert.deepEqual(report1.threatMetrics, report2.threatMetrics);
    assert.deepEqual(report1.postureEvaluation, report2.postureEvaluation);
    assert.ok(report1.threatMetrics.recall >= 0.6);
    assert.equal(report1.threatMetrics.falsePositiveRate, 0);

    // Custom ML-ready detector interface check
    const mockMlDetector = async (sample) => ({
        predictedLabel: sample.label,
        threatScore: sample.label === "malicious" ? 90 : 5,
        threatRisk: sample.label === "malicious" ? "CRITICAL" : "LOW",
        securityPosture: sample.expectedPosture || "UNKNOWN",
        signals: []
    });

    const mlReport = await evaluateDetector({
        dataset,
        detector: mockMlDetector,
        detectorName: "future-ml-model",
        split: "test"
    });
    assert.equal(mlReport.detectorName, "future-ml-model");
    assert.equal(mlReport.split, "test");
    assert.equal(mlReport.threatMetrics.accuracy, 1);
});
