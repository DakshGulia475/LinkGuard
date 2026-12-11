import test from "node:test";
import assert from "node:assert/strict";
import {
  getThreatRiskMeta,
  getSecurityPostureMeta,
  getConfidenceMeta,
  getPolicyStatusMeta,
  formatTransitionType,
  formatBodyStatus,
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
