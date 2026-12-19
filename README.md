# LinkGuard

**SSRF-Protected URL Security Inspection & Four-Dimensional Risk Assessment Platform**

![Node.js](https://img.shields.io/badge/Node.js-ESM-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-5.x-000000?logo=express&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)
![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose_9-47A248?logo=mongodb&logoColor=white)

LinkGuard is a full-stack URL inspection and threat-analysis application. It inspects user-submitted HTTP/HTTPS URLs through an SSRF-hardened request pipeline, evaluates lexical, redirect, TLS, HTML, domain-age, and threat-intelligence signals, and generates a structured **Risk Classification V2** report.

---

## Overview

Phishing links, credential-harvesting pages, and malware droppers frequently disguise themselves behind link shorteners, Unicode/Punycode homographs, multi-hop redirects, or deceptive subdomains. Inspecting a URL safely from a backend service introduces a second challenge: **Server-Side Request Forgery (SSRF)**, where an attacker submits internal, loopback, or cloud-metadata targets.

LinkGuard addresses both problems by combining:
1. **SSRF-resistant URL inspection** that validates hostnames, resolves DNS over HTTPS, pins outbound connections to verified public IP addresses, and revalidates every redirect hop.
2. **Orthogonal risk classification** that separates **Threat Risk** (deceptive or malicious indicators) from **Website Security Posture** (HTTPS and browser security-hardening headers), **Inspection Confidence**, and **SSRF/Input Policy Status**.

A legitimate site can have a weak security posture (e.g., missing CSP or HSTS headers) without being malicious, and a phishing site can serve valid HTTPS with strong security headers. LinkGuard models these dimensions independently so missing security headers never inflate threat risk.

---

## Key Features

- **Authenticated URL Scanning:** JWT-authenticated (`HS256`, `iss: "linkguard"`) scanning and multi-tenant scan history scoped per user.
- **SSRF-Resistant Inspection Pipeline:** Input/hostname validation, Cloudflare DNS-over-HTTPS (DoH) resolution, IPv4/IPv6 public-IP enforcement, IP-pinned sockets with TLS SNI preservation, manual per-hop redirect revalidation (max 5 hops), strict timeouts, and 64 KB response-size caps.
- **URL Lexical & Deception Analysis:** Detects embedded credentials (`userinfo` and domain-spoofing `user@host`), public IP literals, Punycode (`xn--`), confusable Unicode homographs, brand typosquatting/lures, deep subdomains, known shorteners, suspicious executable paths, and open-redirect query parameters.
- **Redirect-Chain & TLS/HTTP Inspection:** Tracks per-hop telemetry, detects HTTPS-to-HTTP downgrades, domain-to-IP transitions, redirect loops, and TLS verification failures.
- **Threat Intelligence & Domain Age:** Queries URLhaus, OpenPhish, and optional Google Safe Browsing across the deduplicated redirect chain, alongside RDAP domain registration age lookups.
- **Static HTML Inspection:** Analyzes bounded HTML responses (`text/html`, `application/xhtml+xml`) for password fields, cross-origin or insecure form actions, external `<meta http-equiv="refresh">` redirects, hidden iframes, and obfuscated script patterns—without executing JavaScript or loading external resources.
- **Four-Dimensional Risk Classification V2:** Computes `threatRisk`, `securityPosture`, `inspectionConfidence`, and `policyStatus` with explainable signal breakdowns.
- **Scan History & Filtering:** Paginated history with substring search and filters for `threatRisk`, `securityPosture`, `inspectionConfidence`, and `policyStatus`.
- **Offline Evaluation Framework:** Versioned, offline-only evaluation runner with leakage-safe group-aware splitting, binary threat metrics, separate posture evaluation, and an ML-ready detector interface.
- **Backend Hardening:** Helmet security headers, Pino structured logging with secret/URL redaction, explicit 16 KB JSON body limit, bounded TTL caching, and configurable rate limiting.

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite Frontend\n(React Router v7, Axios)"] -->|Bearer JWT + JSON| API["Express 5 Backend\n(Helmet, CORS, Rate Limiter, Auth)"]

    API --> Val["Input & Hostname Validation\n(validateurl, validateHostname)"]
    Val -->|REJECTED_INPUT| Report["Risk Report Engine\n(generateRiskReport V2)"]

    Val -->|Valid URL| DoH["Cloudflare DoH + TTL Cache\n(resolveHostname, isPublicIp)"]
    DoH -->|BLOCKED_SSRF| Report
    DoH -->|Public IP| Req["IP-Pinned HTTP/HTTPS Client\n(requestUrl, TLS SNI, 64KB Cap)"]

    Req -->|Manual Hop Loop <= 5| Redir["Redirect Tracer & Telemetry\n(inspectUrl, classifyRedirects)"]
    Redir -->|HTML Body <= 64KB| HTML["Static HTML Analyzer\n(htmlAnalysis)"]
    Redir --> Enrich["Threat Intel & RDAP\n(URLhaus, OpenPhish, GSB, RDAP)"]

    HTML --> Report
    Enrich --> Report
    Report --> Lexical["Lexical & Signal Scoring\n(analyzeUrl, lexicalAnalysis)"]
    Lexical --> DB[("MongoDB\n(Mongoose Scan & User)")]

    Eval["Offline Evaluation Framework\n(server/eval/)"] -.->|Offline Fixtures Only| Report
```

---

## URL Inspection Pipeline

1. **Authentication & Rate Limiting:** `authMiddleware` verifies the Bearer JWT (`HS256`, `iss: "linkguard"`) and `scanRateLimiter` enforces request limits on `POST /api/check-url`.
2. **Input Validation:** `validateInputUrl` rejects malformed URLs, non-HTTP/HTTPS schemes, embedded credentials (`user:pass@`), non-standard ports (anything other than 80/443), and invalid hostname syntax as `REJECTED_INPUT` before any network call or database persistence.
3. **DNS Resolution & Public-IP Validation:** For each hop, `inspectUrl` calls `resolveHostname`, which validates the hostname via `classifyHostname` (blocking `localhost`, `.local`, `.internal`, `.home.arpa`, and single-label internal names), queries Cloudflare DoH (`A` and `AAAA` with `redirect: "error"`), and verifies every resolved address via `isPublicIp` (`ipaddr.js` unicast check).
4. **IP-Pinned Outbound Request:** `requestUrl` connects directly to the validated `pinnedIp` (`agent: false`, custom `lookup` callback) while preserving the `Host` header and TLS SNI (`servername`) for certificate verification.
5. **Redirect Tracing (Max 5 Hops):** Redirects (`301`, `302`, `303`, `307`, `308`) are not followed automatically. Each `Location` target is normalized, loop-checked, and re-validated through DNS and public-IP checks before the next request.
6. **Bounded Static HTML Analysis:** If the final response is `text/html` or `application/xhtml+xml` (within the 64 KB response cap), `analyzeHtmlContent` inspects form actions, password fields, meta refreshes, and static obfuscation patterns without executing scripts or fetching subresources.
7. **Threat Intelligence & RDAP Enrichment:** `checkThreatIntelligenceChain` queries URLhaus, OpenPhish, and (if configured) Google Safe Browsing across the deduplicated list of initial, intermediate, and final URLs. `lookupDomainAge` queries RDAP for the registrable domain's registration date.
8. **Classification & Persistence:** `generateRiskReport` aggregates lexical, redirect, TLS, HTTP, HTML, domain-age, and reputation signals into the four V2 dimensions, persists the report in MongoDB (excluding response bodies and stripping credentials), and returns the JSON report.

---

## Security Design (SSRF Defense-in-Depth)

LinkGuard's inspection engine is designed to prevent requests to loopback, private, link-local, carrier-grade NAT, multicast, and internal hostnames:

- **Strict URL & Port Policy:** Only `http:` (port 80) and `https:` (port 443) URLs without embedded credentials are permitted.
- **Hostname Classification:** Blocks `localhost`, `.localhost`, `.local`, `.internal`, `.home.arpa`, single-label internal hostnames, and reserved special-use TLDs (`.test`, `.invalid`, `.example`) before DNS resolution.
- **Cloudflare DoH Resolution:** Avoids local OS/LAN DNS resolver leakage by querying `https://cloudflare-dns.com/dns-query` with `redirect: "error"` and a 3-second timeout.
- **IPv4 & IPv6 Public-Address Filtering:** `isPublicIp` processes IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) and accepts only `unicast` ranges via `ipaddr.js`.
- **DNS Cache Revalidation:** Cached DNS entries (60s TTL) are only consulted after `classifyHostname` passes and every cached IP is re-validated with `isPublicIp` on every lookup.
- **IP Pinning & TLS SNI Preservation:** `requestUrlCore` disables connection pooling (`agent: false`), pins the socket to the verified IP via a custom `lookup` function, and preserves `Host` and TLS `servername` so certificate validation remains active.
- **Per-Hop Redirect Revalidation:** Every redirect hop undergoes full normalization, loop detection, and DNS/public-IP validation up to a hard cap of **5 redirects**.
- **Resource Limits:** Enforces a 5-second per-request timeout, 15-second overall inspection deadline, and a 64 KB response-body limit.

*Note: Defense-in-depth substantially reduces SSRF risk, though no application can claim immunity against all possible network-layer or infrastructure-level SSRF vectors.*

---

## Risk Classification System

LinkGuard evaluates four independent dimensions under **Schema V2**:

| Dimension | Allowed Values | Purpose |
| :--- | :--- | :--- |
| **Threat Risk** | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN` | Heuristic + reputation score (`0–100`) for deceptive or malicious indicators. |
| **Website Security Posture** | `STRONG`, `MODERATE`, `WEAK`, `NOT_APPLICABLE`, `UNKNOWN` | Evaluates HTTPS transport, TLS verification, and browser security headers (`0–100` for HTTPS 2xx HTML documents). |
| **Inspection Confidence** | `HIGH`, `LIMITED`, `NONE` | Reflects how much network and HTTP metadata telemetry was observed. |
| **Policy Status** | `ALLOWED`, `BLOCKED_SSRF`, `REJECTED_INPUT` | Indicates whether the URL passed input validation and SSRF policy checks. |

### Threat-Risk Thresholds & Key Rules

- **`80–100` -> `CRITICAL`**, **`50–79` -> `HIGH`**, **`25–49` -> `MEDIUM`**
- **`0–24` -> `LOW`** **only if** `inspectionConfidence === "HIGH"` and `policyStatus === "ALLOWED"`; otherwise **`UNKNOWN`** (incomplete or blocked inspections are never labeled `LOW`).
- **Redirect Score Cap:** All `redirect.*` signals combined are deduplicated and capped at **40 points**.
- **Apex-to-`www` Handling:** Transitions sharing the same registrable domain (via `tldts`) are classified as `same_domain` (+0 threat points).
- **Posture Independence:** Missing security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) deduct from `securityPostureScore` only and add **0 threat points**.
- **SSRF Blocks:** Blocked private/internal targets are policy events (`BLOCKED_SSRF`, `0` points for `redirect.private_target`) and do not imply the target is malware.

---

## Threat Intelligence & Domain Age

LinkGuard integrates external context providers with strict timeouts (`3000ms`), bounded responses, and `redirect: "error"`:

- **URLhaus (`urlhaus-api.abuse.ch`):** Checks URLs against the URLhaus malware database (optional `URLHAUS_AUTH_KEY`).
- **OpenPhish (`openphish.com/feed.txt`):** Downloads and caches (15-minute TTL, 5 MB max response cap) the OpenPhish feed for exact URL matching.
- **Google Safe Browsing (Optional):** Enabled only when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
- **RDAP Domain Age (`rdap.org`):** Looks up registration dates for the validated registrable domain (1-hour TTL cache). Newly registered domains (`< 30` days) add a contextual `+10` signal (`domain.newly_registered`) and never classify a site as malicious on age alone.

**Conservative Aggregation Rules:**
- Threat intelligence checks the deduplicated set of initial, intermediate redirect, and final URLs (`checkThreatIntelligenceChain`).
- A confirmed `malicious` match on an earlier hop is never erased by a clean final URL.
- If any provider times out, hits HTTP `429` rate limits, or fails, its result is `unavailable`—which is **never** treated as `clean` and **never** increases `inspectionConfidence`.

---

## Evaluation Framework

The offline evaluation framework lives in [`server/eval/`](file:///c:/Users/welome/Desktop/LinkGuard/server/eval/README.md) and runs **100% offline** against static fixtures without fetching URLs over the network:

- **Metrics:** Computes confusion matrix (`tp`, `fp`, `tn`, `fn`), precision, recall, F1-score, false-positive rate, accuracy, per-signal metrics (`computeSignalMetrics`), and separate security posture accuracy (`computePostureMetrics`).
- **Leakage Prevention:** `groupAwareSplit` groups samples by `groupKey`, `campaignId`, or registrable domain (`tldts`) before splitting into `train`/`val`/`test`, verified by `assertNoGroupLeakage`.
- **ML-Ready Interface:** `evaluateDetector({ dataset, detector })` accepts any async detector returning `{ predictedLabel, threatScore, threatRisk, securityPosture, signals }`, allowing future ML models to be benchmarked alongside the current rule-based engine.

> **Important Note:** The included dataset ([`server/eval/datasets/v1/benchmark.json`](file:///c:/Users/welome/Desktop/LinkGuard/server/eval/datasets/v1/benchmark.json)) contains **16 samples** and serves strictly as a **smoke/regression fixture**. It is not statistically representative of real-world phishing or malware detection performance.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 18, Vite 6, React Router 7, Axios, Lucide React |
| **Backend** | Node.js (ESM), Express 5, Mongoose 9, MongoDB, JWT (`jsonwebtoken`), `bcrypt`, Helmet, Pino, `ipaddr.js`, `tldts` |
| **Testing** | Node.js built-in test runner (`node --test`) |

---

## Project Structure

```text
LinkGuard/
├── client/
│   ├── src/
│   │   ├── api/            # Axios client, auth & scan API modules
│   │   ├── components/     # DimensionBadge, RedirectChain, SignalsList, SecurityHeaders, etc.
│   │   ├── context/        # AuthContext provider
│   │   ├── pages/          # ScannerPage, ScanReportPage, ScanHistoryPage, Dashboard, Auth pages
│   │   └── utils/          # V2 formatters & JWT tokenStorage
│   ├── test/               # Frontend formatter & V2 validation unit tests
│   └── package.json
└── server/
    ├── config/             # MongoDB connection setup
    ├── controllers/        # authController, urlController, scanController
    ├── eval/               # Offline evaluation runner, metrics, dataset splitter, v1 smoke dataset
    ├── middleware/         # authMiddleware, corsMiddleware, errorHandler, rateLimiter
    ├── models/             # User and Scan (V2 schema) Mongoose models
    ├── routes/             # authRoutes, urlRoutes, scanRoutes
    ├── test/               # 15 backend unit, integration, and security test suites
    ├── utils/              # SSRF transport, DoH resolver, lexical/HTML/threat-intel/RDAP, V2 report engine
    ├── server.js
    └── package.json
```

---

## Installation and Setup

### Prerequisites
- **Node.js** (v20+ recommended; tested on Node.js with ESM and built-in `node --test`)
- **MongoDB** (local instance or MongoDB Atlas URI)

### 1. Clone and Install Dependencies

```bash
git clone <repository-url>
cd LinkGuard

cd server
npm install

cd ../client
npm install
```

### 2. Configure Environment Variables

Create `server/.env` (and optionally `client/.env`) using the variables documented in the [Environment Variables](#environment-variables) section below.

### 3. Start MongoDB, Backend, and Frontend

Ensure MongoDB is running, then start the backend and frontend in separate terminals:

```bash
# Terminal 1 — Backend (from server/)
npm run dev
# or for production:
npm start
```

```bash
# Terminal 2 — Frontend (from client/)
npm run dev
```

The backend runs on `http://localhost:5000` by default and the Vite frontend runs on `http://localhost:5173`.

---

## Environment Variables

### Server (`server/.env`)

| Variable | Required | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `MONGODB_URI` | Yes | — | MongoDB connection string (e.g., `mongodb://127.0.0.1:27017/linkguard`) |
| `JWT_SECRET` | Yes | — | Secret key used to sign and verify `HS256` JWTs |
| `PORT` | No | `5000` | HTTP port for the Express server |
| `CLIENT_URL` | No | Dev localhost origins | Allowed CORS origin in production |
| `NODE_ENV` | No | `development` | Set to `production` in production or `test` during tests |
| `TRUST_PROXY` | No | Disabled | Validated Express `trust proxy` setting (hop count `1–10`, IP, CIDR, or `loopback`/`linklocal`/`uniquelocal`; `true` is rejected) |
| `JWT_EXPIRES_IN` | No | `1d` | JWT expiration duration |
| `LOG_LEVEL` | No | `info` (`silent` in test) | Pino log level |
| `THREAT_INTEL_ENABLED` | No | Enabled | Set to `false` to disable external threat-intelligence lookups |
| `URLHAUS_API_URL` | No | `https://urlhaus-api.abuse.ch/v1/url/` | URLhaus lookup endpoint |
| `URLHAUS_AUTH_KEY` | No | — | Optional URLhaus `Auth-Key` header |
| `OPENPHISH_FEED_URL` | No | `https://openphish.com/feed.txt` | OpenPhish feed URL |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | — | Enables optional Google Safe Browsing v4 lookups when set |
| `RDAP_ENABLED` | No | Enabled | Set to `false` to disable RDAP domain-age lookups |
| `RDAP_BASE_URL` | No | `https://rdap.org/domain/` | RDAP lookup base URL |
| `AUTH_RATE_LIMIT_MAX` | No | `30` | Max auth requests per window |
| `AUTH_RATE_LIMIT_WINDOW_MS` | No | `900000` | Auth rate-limit window (ms) |
| `SCAN_RATE_LIMIT_MAX` | No | `60` | Max scan requests per window |
| `SCAN_RATE_LIMIT_WINDOW_MS` | No | `900000` | Scan rate-limit window (ms) |
| `RATE_LIMIT_MAX_KEYS` | No | `10000` | Max tracked IP buckets in the in-memory rate limiter |
| `DISABLE_RATE_LIMIT` | No | `false` | Set to `true` to bypass rate limiting in local testing |
| `ENABLE_DEV_RISK_FIXTURE` | No | `false` | Enables the allowlisted dev-only high-risk integration fixture (strictly disabled in `production`) |

### Client (`client/.env`)

| Variable | Required | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `VITE_API_BASE_URL` | No | `http://localhost:5000` | Base URL for backend API requests |

---

## API Documentation

All JSON endpoints enforce a `16kb` request body limit. Protected routes require `Authorization: Bearer <token>` and return `401` when missing, expired, or invalid.

| Method | Endpoint | Authentication | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Returns `{ "status": "ok", "message": "LinkGuard backend is running" }`. |
| `POST` | `/api/auth/register` | Public (Rate-limited) | Registers a user (`email`, `password` min 8 chars, max 72 bytes). Returns `201`, `400`, or `409`. |
| `POST` | `/api/auth/login` | Public (Rate-limited) | Authenticates user and returns `{ user, token }` (`200`) or `401`. |
| `GET` | `/api/auth/me` | Bearer JWT | Returns `{ user: { id, email } }` for the authenticated user. |
| `POST` | `/api/check-url` | Bearer JWT (Rate-limited) | Inspects `{ "url": "https://example.com" }`, persists V2 scan, and returns the report (`200`), or returns `400` (`REJECTED_INPUT`) without persisting. |
| `GET` | `/api/scans` | Bearer JWT | Returns paginated V2 scans for `req.user.id`. Supports `page`, `limit` (`1–100`), `threatRisk`, `securityPosture`, `inspectionConfidence`, `policyStatus`, and `search`. |
| `GET` | `/api/scans/:id` | Bearer JWT | Returns full V2 scan report scoped to `req.user.id` (`404` if not found/not owned, `422` if legacy V1). |
| `DELETE` | `/api/scans/:id` | Bearer JWT | Deletes a scan owned by `req.user.id` (`404` if not found/not owned). |

---

## Testing & Verification

### Commands

```bash
# Backend unit, integration, and security tests (from server/)
npm test

# Offline evaluation benchmark (from server/)
npm run eval

# Frontend unit tests (from client/)
npm test

# Frontend production build (from client/)
npm run build
```

### Latest Verified Results

- **Backend Tests (`cd server && npm test`):** `128/128` passed across 15 test files.
- **Frontend Tests (`cd client && npm test`):** `4/4` passed (`testFormatters.js`).
- **Frontend Build (`cd client && npm run build`):** Succeeded (`vite build`, 0 errors).
- **Offline Evaluation (`cd server && npm run eval`):** Exited `0` on the 16-sample `v1/benchmark.json` smoke fixture.

---

## Screenshots

*No screenshots are currently included in the repository. Add UI captures under `docs/screenshots/` (e.g., Scanner, V2 Scan Report, and Scan History views) and link them here.*

---

## Limitations

- **Rule-Based Detection Only:** Production risk scoring is deterministic and rule-based; no ML model training or inference is implemented.
- **Smoke-Test Benchmark Size:** The 16-sample evaluation dataset verifies pipeline and metric correctness but does not measure real-world phishing detection generalization.
- **External Provider Dependencies:** Live threat-intelligence and RDAP results depend on outbound network access, third-party uptime, and provider rate limits; automated tests mock external HTTP calls.
- **Single-Instance Rate Limiting:** `authRateLimiter` and `scanRateLimiter` use an in-memory `Map` by default unless a shared `store` adapter is provided.
- **JWT Storage Trade-Off:** The SPA stores bearer tokens in `localStorage` (with client-side expiry checks), which relies on React XSS hygiene rather than `HttpOnly` cookies.
- **Frontend Test Scope:** Client tests cover pure formatter and V2 validation utilities; React DOM/component rendering tests are not yet implemented.

---

## Future Scope

- Expand the labeled offline dataset to hundreds of diverse benign and malicious URLs for statistically meaningful benchmarking.
- Integrate and benchmark a trained ML classifier using the existing `evaluateDetector` interface.
- Wire a shared distributed rate-limit store (e.g., MongoDB TTL collection or Redis) for multi-instance deployments.
- Add React Testing Library component tests for `ScannerPage`, `ScanReportPage`, and `ScanHistoryPage`.
- Add scheduled/controlled integration checks against live threat-intelligence providers.

---

## Summary

LinkGuard combines SSRF-hardened URL inspection, multi-source signal enrichment, and an explainable four-dimensional classification model backed by an offline evaluation harness and automated security tests.
