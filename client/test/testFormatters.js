import test from "node:test";
import assert from "node:assert/strict";
import {
  getThreatRiskMeta,
  getSecurityPostureMeta,
  getConfidenceMeta,
  getPolicyStatusMeta,
  getReputationMeta,
  formatTransitionType,
  formatBodyStatus,
  isValidV2ScanReport,
} from "../src/utils/formatters.js";

test("V2 threat risk formatters never claim LOW means safe", () => {
  const lowV2 = getThreatRiskMeta("LOW");
  assert.equal(lowV2.label, "LOW");
  assert.match(lowV2.description, /does not mean guaranteed safe/i);

  assert.equal(getThreatRiskMeta("CRITICAL").label, "CRITICAL");
  assert.equal(getThreatRiskMeta("UNKNOWN").label, "UNKNOWN");
});

test("Security posture, confidence, policy, transition, and body status formatters cover all V2 values", () => {
  assert.equal(getSecurityPostureMeta("STRONG").label, "STRONG");
  assert.equal(getSecurityPostureMeta("MODERATE").label, "MODERATE");
  assert.equal(getSecurityPostureMeta("WEAK").label, "WEAK");
  assert.equal(getSecurityPostureMeta("NOT_APPLICABLE").label, "NOT APPLICABLE");
  assert.equal(getSecurityPostureMeta("UNKNOWN").label, "UNKNOWN");

  assert.equal(getConfidenceMeta("HIGH").label, "HIGH");
  assert.equal(getConfidenceMeta("LIMITED").label, "LIMITED");
  assert.equal(getConfidenceMeta("NONE").label, "NONE");

  assert.equal(getPolicyStatusMeta("ALLOWED").label, "ALLOWED");
  assert.equal(getPolicyStatusMeta("BLOCKED_SSRF").label, "BLOCKED SSRF");
  assert.equal(getPolicyStatusMeta("REJECTED_INPUT").label, "REJECTED INPUT");

  assert.equal(formatTransitionType("domain_to_ip"), "Domain → Public IP");
  assert.match(formatBodyStatus("not_read"), /not read/i);
});

test("Reputation formatter distinguishes malicious, unavailable, clean, and not_checked honestly", () => {
  assert.equal(getReputationMeta("malicious").label, "MALICIOUS");
  const unavailable = getReputationMeta("unavailable");
  assert.equal(unavailable.label, "UNAVAILABLE");
  assert.match(unavailable.description, /never treated as clean/i);
  const clean = getReputationMeta("clean");
  assert.match(clean.description, /does not guarantee safety/i);
  assert.equal(getReputationMeta("not_checked").label, "NOT CHECKED");
});

test("isValidV2ScanReport accepts V2 scans and rejects retired legacy V1 scans", () => {
  const v2 = {
    schemaVersion: 2,
    url: "https://example.com/",
    assessment: {
      threatRisk: "LOW",
      securityPosture: "STRONG",
      inspectionConfidence: "HIGH",
      policyStatus: "ALLOWED",
      threatScore: 0,
    },
  };
  assert.equal(isValidV2ScanReport(v2), true);

  const legacyV1 = {
    url: "https://old.example.com/",
    assessment: {
      riskLevel: "low",
      status: "completed",
      summary: "Old V1 scan",
    },
  };
  assert.equal(isValidV2ScanReport(legacyV1), false);
});
