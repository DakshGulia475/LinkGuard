# LinkGuard Offline Evaluation Framework

This directory provides a deterministic, **offline-only** evaluation framework for LinkGuard's rule-based detection engine and future ML models.

## Guarantees
- **Offline by default**: Evaluation never fetches or visits URLs from the dataset.
- **Leakage prevention**: `groupAwareSplit()` groups samples by `groupKey`, `campaignId`, or registrable domain (`tldts`) so correlated URLs never span `train`, `val`, and `test`.
- **Dimension separation**: Threat classification (`threatMetrics`) is evaluated separately from Website Security Posture (`postureEvaluation`).
- **ML-ready interface**: `evaluateDetector({ dataset, detector })` accepts any async `(sample) => { predictedLabel, threatScore, threatRisk, securityPosture, signals }` function.

## Running Evaluation

From `server/`:
```bash
npm run eval
```

Or with options:
```bash
node eval/runEval.js --split test --out eval-report.json
```
