# LinkGuard — System Architecture & Backend Specification

## 1. Overview & Primary Objective

LinkGuard is an intelligent URL analysis, security inspection, and threat detection backend and frontend platform. It allows users to submit URLs for deep SSRF-protected inspection, receives a structured four-dimensional Risk Classification V2 report, and securely stores historical inspection data.

In **Risk Classification V2**, every scan independently evaluates four orthogonal dimensions instead of collapsing them into a single risk label:
1. **`threatRisk`**: `LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN` (deterministic 0–100 score; `LOW` requires `HIGH` confidence and `ALLOWED` policy, and never means guaranteed safe).
2. **`securityPosture`**: `STRONG | MODERATE | WEAK | NOT_APPLICABLE | UNKNOWN` (7-step precedence engine separating transport/TLS/HTML security headers from maliciousness).
3. **`inspectionConfidence`**: `HIGH | LIMITED | NONE` (derived from per-hop and aggregate network/HTTP telemetry).
4. **`policyStatus`**: `ALLOWED | BLOCKED_SSRF | REJECTED_INPUT` (distinguishes syntax/credential input rejection from SSRF blocks and allowed inspections).

Key architectural guarantees:
- Authenticate requests using JWT bearer tokens.
- Reject malformed URLs, unsupported schemes, non-standard ports, invalid hostname syntax, and embedded credentials (`user:pass@`) as `REJECTED_INPUT` before making any network request or persisting an ordinary scan.
- Persist completed/partial/SSRF-blocked V2 scan reports into MongoDB associated with `req.user.id`, with `schemaVersion: 2` and a safe legacy adapter (`adaptLegacyScan.js`) for historical V1 records.
- Redact credentials embedded in URLs across all inspection, hop telemetry, transition, and persistence paths.
- Provide full scan history retrieval (`GET /api/scans`) with pagination, V1/V2 dimension filtering (`riskLevel`, `threatRisk`, `securityPosture`, `inspectionConfidence`, `policyStatus`), safe substring search, and projection optimization.
- Keep `reputation.status` strictly as `"not_checked"` until a real reputation provider is integrated.

---

### 1.1 Risk Classification V2 Scoring & Rules

- **Threat-Risk Scoring (0–100)**:
  - `redirect.cross_domain`: +10 (using `tldts` Public Suffix List; apex-to-www and same-registrable-domain subdomains are `same_domain` +0; initial shortener handoff exempted; repeated visits deduplicated)
  - `redirect.domain_to_ip`: +15 (deduplicated; does not double-count `url.ip_host`)
  - `redirect.ip_to_domain`: +10
  - `redirect.cross_domain_downgrade`: +15 (also applies to domain-to-IP, IP-to-domain, and different-public-IP downgrades; same-domain and same-IP downgrades add +0 threat points and force `WEAK` posture)
  - `redirect.suspicious_chain`: +15
  - `redirect.excessive_same_domain_hops`: +15 (3+ same-domain hops when not already flagged as loop/limit)
  - All `redirect.*` points combined are capped at **40** points after deduplication.
  - `url.ip_host`: +10 (public IP literal in initial URL)
  - `url.punycode`: +10
  - `url.deep_subdomain`: +10 (3+ subdomain labels beyond registrable domain)
  - `url.shortener`: +5 (curated built-in shortener list)
  - `url.userinfo`: +10
  - `url.userinfo_spoof`: +35
  - `tls.identity_mismatch`: +15 only when corroborated by deception signals (`url.punycode`, `url.userinfo`, `url.userinfo_spoof`, `url.deep_subdomain`, `url.ip_host`, or suspicious redirect transitions).
  - Thresholds: `0–24` => `LOW` (only if `inspectionConfidence === "HIGH"` and `policyStatus === "ALLOWED"`, else `UNKNOWN`), `25–49` => `MEDIUM`, `50–79` => `HIGH`, `80–100` => `CRITICAL`.
- **Security Posture Precedence**:
  1. Any actually contacted HTTP hop, HTTPS-to-HTTP downgrade, or TLS verification failure => `WEAK`
  2. No destination contacted and no transport evidence => `UNKNOWN`
  3. Final HTTP status `401`, `403`, or `429` => `UNKNOWN`
  4. Final HTTP status `404`, `410`, `500+`, or unhandled `3xx` => `NOT_APPLICABLE`
  5. Mid-chain termination over HTTPS without downgrade or TLS failure => `UNKNOWN`
  6. HTTPS `304`, `204`, or successful non-document payload => `NOT_APPLICABLE`
  7. Successfully inspected HTTPS `2xx` HTML/document response => 100 minus deductions (`HSTS -15`, `CSP -20`, `X-Frame-Options -10` unless `CSP frame-ancestors` present, `X-Content-Type-Options -10`, `Referrer-Policy -5`, `Permissions-Policy -5`), classified into `85–100 STRONG`, `55–84 MODERATE`, `0–54 WEAK`.

---

## 2. Database Design & Schemas

The database uses MongoDB managed via Mongoose.

### 2.1 User Model (`server/models/user.js`)
- `_id`: ObjectId (primary key)
- `email`: String (lowercase, trimmed, unique, required)
- `passwordHash`: String (bcrypt hash, cost factor 12, select: false)
- `createdAt`, `updatedAt`: Timestamps

### 2.2 Scan Model (`server/models/scan.js`)
Represents an immutable historical URL scan report. Fetched website response bodies are strictly omitted.

| Field | Type | Description |
| :--- | :--- | :--- |
| `userId` | `ObjectId` (ref: `User`) | Required. The owner of the scan (indexed via compound indexes). |
| `url` | `String` | Required, trimmed, max 2048 chars. Automatically sanitized by stripping embedded user credentials (`user:pass@`) and hash fragments. |
| `assessment.riskLevel` | `String` | Enum: `['low', 'medium', 'high', 'inconclusive']`. Indexed. |
| `assessment.status` | `String` | Enum: `['completed', 'partial', 'inconclusive']`. |
| `assessment.summary` | `String` | Required human-readable summary. |
| `assessment.reasons` | `[String]` | Array of explanation messages explaining risk factors. |
| `signals.url` | `[Signal]` | Array of signals related to URL structure (protocols, punycode, IP literals, etc.). |
| `signals.redirects` | `[Signal]` | Array of signals related to redirect hops and cross-host transitions. |
| `signals.http` | `[Signal]` | Array of signals related to HTTP status and browser security headers. |
| `inspection.originalUrl`| `String` | Initial inspected URL (credential-sanitized). |
| `inspection.finalUrl` | `String` | Destination URL after redirect resolution (credential-sanitized). |
| `inspection.httpStatus` | `Number` | HTTP status code received (e.g. 200, 404). |
| `inspection.contentType`| `String` | Declared content type header. |
| `inspection.responseBytes`| `Number`| Size of response body (bytes counted without persisting body). |
| `inspection.redirectCount`| `Number`| Count of redirects traversed. |
| `inspection.redirectChain`| `[RedirectHop]` | Array of `{ statusCode, from, to }` hops (credentials stripped). |
| `inspection.securityHeaders`| `Mixed` | Boolean presence map (`strictTransportSecurity`, `contentSecurityPolicy`, etc.). |
| `reputation.status` | `String` | Default: `"not_checked"`. |
| `reputation.provider` | `String` | Default: `null`. |
| `limitations` | `[String]` | Caveats regarding rule-based inspection guarantees. |
| `createdAt`, `updatedAt` | `Date` | Timestamps managed by Mongoose. |

#### Database Indexes:
- `{ userId: 1, createdAt: -1 }` — Optimizes newest-first history pagination per user.
- `{ userId: 1, "assessment.riskLevel": 1, createdAt: -1 }` — Optimizes filtered queries.

---

## 3. User Ownership Model

- **Multi-Tenant Isolation**: Every scan document stores the `userId` of the authenticated user who initiated the scan.
- **Query Scoping**: All scan queries (`GET /api/scans`, `GET /api/scans/:id`, `DELETE /api/scans/:id`) enforce ownership at the database query level:
  ```javascript
  Scan.findOne({ _id: id, userId: req.user.id })
  Scan.findOneAndDelete({ _id: id, userId: req.user.id })
  ```
- **Information Leakage Prevention**: If User A attempts to access or delete User B's scan ID, the server returns `404 Scan report not found` rather than `403 Forbidden`. This prevents malicious users from scanning or enumerating database IDs to detect other users' activity.

---

## 4. API Endpoints Reference

### 4.1 Authentication Endpoints

#### `POST /api/auth/register`
- Public endpoint.
- Body: `{ "email": "user@example.com", "password": "securePassword123" }`
- Response (201 Created):
  ```json
  {
    "message": "user registeration successfull",
    "user": {
      "id": "673cf87a2dfb145...",
      "email": "user@example.com"
    }
  }
  ```

#### `POST /api/auth/login`
- Public endpoint.
- Body: `{ "email": "user@example.com", "password": "securePassword123" }`
- Response (200 OK):
  ```json
  {
    "message": "login successfull",
    "user": {
      "id": "673cf87a2dfb145...",
      "email": "user@example.com"
    },
    "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
  }
  ```

#### `GET /api/auth/me`
- Requires `Authorization: Bearer <token>`.
- Response (200 OK):
  ```json
  {
    "user": {
      "id": "673cf87a2dfb145...",
      "email": "user@example.com"
    }
  }
  ```

---

### 4.2 URL Inspection & Persistence

#### `POST /api/check-url`
- Protected by `authMiddleware`. Requires `Authorization: Bearer <token>`.
- Body:
  ```json
  {
    "url": "https://example.com"
  }
  ```
- Workflow:
  1. Validates absolute HTTP/HTTPS URL format.
  2. Inspects destination with SSRF prevention (DNS resolution, IP-pinning, redirect limits).
  3. Generates structured risk report.
  4. Automatically persists report into MongoDB associated with `req.user.id`.
  5. Strips embedded credentials in URLs before saving.
  6. Returns report containing generated database `id`.
  7. If database persistence fails, returns `500 Failed to persist scan report` (never returns 200).
- Response (200 OK):
  ```json
  {
    "id": "674128f099182a...",
    "url": "https://example.com/",
    "assessment": {
      "riskLevel": "low",
      "status": "completed",
      "summary": "No configured warning or high-concern indicators were detected. This is not a guarantee of safety.",
      "reasons": []
    },
    "signals": {
      "url": [
        {
          "id": "url.https",
          "severity": "info",
          "message": "The URL uses HTTPS.",
          "evidence": { "protocol": "https:" }
        }
      ],
      "redirects": [],
      "http": [
        {
          "id": "http.status",
          "severity": "info",
          "message": "An HTTP response was received.",
          "evidence": { "statusCode": 200 }
        }
      ]
    },
    "inspection": {
      "originalUrl": "https://example.com/",
      "finalUrl": "https://example.com/",
      "httpStatus": 200,
      "contentType": "text/html; charset=utf-8",
      "responseBytes": 1256,
      "redirectCount": 0,
      "redirectChain": [],
      "securityHeaders": {
        "strictTransportSecurity": true,
        "contentSecurityPolicy": true,
        "xContentTypeOptions": true,
        "xFrameOptions": true,
        "referrerPolicy": true,
        "permissionsPolicy": true
      }
    },
    "reputation": {
      "status": "not_checked",
      "provider": null
    },
    "limitations": [
      "No external threat-reputation service was consulted.",
      "Rule-based indicators cannot identify every malicious URL.",
      "A low risk assessment is not a guarantee that a destination is safe."
    ]
  }
  ```

---

### 4.3 Scan History Endpoints

#### `GET /api/scans`
- Retrieves paginated scan history for the authenticated user only.
- Query Parameters:
  - `page` (optional, default: `1`): Positive integer.
  - `limit` (optional, default: `10`, max: `100`): Positive integer.
  - `riskLevel` (optional): Filter by `low`, `medium`, `high`, `inconclusive`.
  - `search` (optional): Search domain or URL substring (max 200 chars, regex-escaped).
- Sort order: Newest first (`createdAt: -1`).
- Projection: Omits heavy `signals`, `inspection`, and `limitations` subdocuments for list efficiency.
- Response (200 OK):
  ```json
  {
    "scans": [
      {
        "id": "674128f099182a...",
        "url": "https://example.com/",
        "assessment": {
          "riskLevel": "low",
          "status": "completed",
          "summary": "No configured warning or high-concern indicators were detected...",
          "reasons": []
        },
        "createdAt": "2026-11-23T14:30:00.000Z",
        "updatedAt": "2026-11-23T14:30:00.000Z"
      }
    ],
    "pagination": {
      "total": 1,
      "page": 1,
      "limit": 10,
      "totalPages": 1,
      "hasNextPage": false,
      "hasPrevPage": false
    }
  }
  ```

#### `GET /api/scans/:id`
- Retrieves the complete saved report by scan ID.
- Strict ownership check: returns `404` if nonexistent or if it belongs to another user.
- Validates 24-character hexadecimal MongoDB ObjectId format (`400` if malformed).
- Response (200 OK): Complete report structure including `signals`, `inspection`, `reputation`, and `limitations`.

#### `DELETE /api/scans/:id`
- Deletes the historical report.
- Strict ownership check: returns `404` if nonexistent or if it belongs to another user.
- Response (200 OK):
  ```json
  {
    "message": "Scan report deleted successfully",
    "id": "674128f099182a..."
  }
  ```

---

## 5. Security Decisions & Threat Model

1. **SSRF Protections (Uncompromised)**:
   - All network requests inside `inspectUrl` and `requestUrlCore` pin requests directly to resolved public IP addresses.
   - Private, loopback, multicast, link-local, and reserved IPv4/IPv6 ranges are rejected immediately before socket connection.
   - Redirect chains strictly re-evaluate hostname and destination IP before following.

2. **Credential Redaction**:
   - URLs formatted like `https://admin:password@target.com/` have credentials stripped before any persistence, log, or report generation.
   - The Mongoose `Scan` schema uses a strict setter and `pre('save')` hook to ensure credentials never land on disk.

3. **ReDoS & Query Injection Prevention**:
   - Search parameters undergo regex metacharacter escaping (`/[.*+?^${}()|[\]\\]/g`) and are bounded to 200 characters.
   - MongoDB IDs are validated against `/^[0-9a-fA-F]{24}$/`.

4. **CORS & Preflight Handling**:
   - Configured via `server/middleware/corsMiddleware.js`.
   - Supports `process.env.CLIENT_URL` and local Vite development servers (`http://localhost:5173`, `http://127.0.0.1:5173`).
   - Allows headers `Content-Type`, `Authorization`, `X-Requested-With`, `Accept`.
   - Preflight `OPTIONS` requests return status `204`.
   - Wildcards (`*`) are disallowed in production mode.

5. **Centralized Error Handling**:
   - Checks `res.headersSent` at entry; if headers were already sent, delegates to the default Express handler (`return next(err)`).
   - `SyntaxError` from malformed JSON payloads returns `400 Bad Request`.
   - Mongoose `CastError` returns `400 Bad Request`.
   - Mongoose `ValidationError` returns `400 Bad Request`.
   - Unhandled server errors return `500 Internal server error` without leaking stack traces or internal secrets.

6. **Rate Limiting & Memory Bounds**:
   - **Route-Specific Scoping**: `authRateLimiter` is mounted directly on sensitive mutation endpoints (`POST /api/auth/register` and `POST /api/auth/login`) in `authRoutes.js`. The session-check endpoint `GET /api/auth/me` is protected by `authMiddleware` but not subject to the strict 30-attempt limiter, preventing UI session lockouts.
   - **Scan Endpoint Limiting**: `scanRateLimiter` protects `POST /api/check-url` (60 scans / 15 minutes).
   - **Memory Bounds & Capacity Protection**: Rate limiters enforce `maxKeys` (default: 10,000, configurable via `RATE_LIMIT_MAX_KEYS`). When capacity is reached, expired entries are purged. If capacity remains exhausted, active client buckets are **never silently evicted** (preventing attackers from bypassing limits by generating spoofed keys); instead, new keys are safely rejected with `429 Too Many Requests` (`Retry-After: 60`).
   - **Multi-Instance Limitation**: The rate limiter is currently in-memory per Node process. In multi-instance / clustered deployments, each container maintains its own bucket map. Production multi-instance setups should pair this with ingress/API gateway rate limiting or migrate to a shared backend store.

7. **Safe Reverse-Proxy Trust (`TRUST_PROXY`)**:
   - Reverse-proxy trust is **disabled by default** (`TRUST_PROXY` absent).
   - Arbitrary trust (`TRUST_PROXY=true`) is explicitly rejected during startup to prevent `X-Forwarded-For` header spoofing.
   - Supports deliberate, validated configurations:
     - Numeric proxy-hop count (e.g. `TRUST_PROXY=1` for single reverse proxy such as Nginx or AWS ALB).
     - Trusted IP addresses or CIDR subnets (e.g. `TRUST_PROXY=127.0.0.1, 10.0.0.0/8`).
     - Predefined Express keywords (`loopback`, `linklocal`, `uniquelocal`).
   - Hosting topology match: The configuration must accurately reflect the number of upstream proxies so `req.ip` correctly identifies the remote client rather than conflating all users into the proxy's IP.

---

## 6. Environment Configuration

The following environment variables are supported in `server/.env`:

| Variable | Description | Example / Default |
| :--- | :--- | :--- |
| `PORT` | Server listening port | `5000` |
| `MONGODB_URI` | MongoDB connection string | `mongodb://localhost:27017/linkguard` |
| `JWT_SECRET` | Secret key for signing JWTs | (Strong random secret) |
| `CLIENT_URL` | Allowed frontend origin for CORS | `http://localhost:5173` |
| `NODE_ENV` | Environment mode (`development`, `production`, `test`) | `development` |
| `TRUST_PROXY` | Proxy hop count or trusted CIDR list (disabled by default) | `1` or `127.0.0.1, loopback` |
| `AUTH_RATE_LIMIT_MAX` | Max auth attempts per window | `30` |
| `AUTH_RATE_LIMIT_WINDOW_MS` | Auth rate limit window (ms) | `900000` (15 min) |
| `SCAN_RATE_LIMIT_MAX` | Max URL scans per window | `60` |
| `SCAN_RATE_LIMIT_WINDOW_MS` | Scan rate limit window (ms) | `900000` (15 min) |
| `RATE_LIMIT_MAX_KEYS` | Max tracked IP buckets per limiter | `10000` |

*(Note: Never commit `.env` or expose production connection strings.)*

---

## 7. Automated Testing

Run the full automated test suite using:
```bash
npm test --prefix server
```

The test runner executes:
1. `test/testHttpInspection.js` (15 tests) — Transport core, IP pinning, redirect limiting, response bounds.
2. `test/testRiskReport.js` (19 tests) — Risk scoring, heuristic signal analyzers, report structure integrity.
3. `test/testPhase1Backend.js` (19 tests) — End-to-end Phase 1 & 1.1 features:
   - Successful scan persistence.
   - Persistence failure error handling.
   - Unauthenticated request rejection.
   - Cross-user retrieval prevention.
   - Cross-user deletion prevention.
   - Pagination slicing and metadata.
   - Risk level filtering.
   - Substring search and regex character escaping.
   - Invalid MongoDB ID validation.
   - Invalid query parameter bounds.
   - CORS preflight options & headers.
   - Embedded URL credential redaction.
   - Centralized JSON error formatting.
   - Error handler delegation when `res.headersSent` is true.
   - Missing auth context preventing URL inspection call.
   - Reverse-proxy trust configuration parsing and rejection of `true`/invalid entries.
   - Rate-limiter capacity behavior without active-bucket eviction.
   - Route-specific auth rate limiting (/register & /login throttled, /me unthrottled).
   - Express integration (/health and 404).

Total: **53 passing automated tests** (0 failures).

---

## 8. Manual Postman / cURL Testing Instructions

### Step 1: Register a new user
```bash
curl -X POST http://localhost:5000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "tester@example.com", "password": "password123"}'
```

### Step 2: Login and get JWT token
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "tester@example.com", "password": "password123"}'
```
*Copy the `token` value from the response.*

### Step 3: Test URL scan with persistence
```bash
curl -X POST http://localhost:5000/api/check-url \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"url": "https://example.com"}'
```
*Verify status 200 and note the `id` field in the response.*

### Step 4: Retrieve scan history (paginated)
```bash
curl -X GET "http://localhost:5000/api/scans?page=1&limit=5" \
  -H "Authorization: Bearer <TOKEN>"
```

### Step 5: Filter scan history by risk level
```bash
curl -X GET "http://localhost:5000/api/scans?riskLevel=low" \
  -H "Authorization: Bearer <TOKEN>"
```

### Step 6: Search scan history by domain
```bash
curl -X GET "http://localhost:5000/api/scans?search=example" \
  -H "Authorization: Bearer <TOKEN>"
```

### Step 7: Retrieve single full scan report
```bash
curl -X GET http://localhost:5000/api/scans/<SCAN_ID> \
  -H "Authorization: Bearer <TOKEN>"
```

### Step 8: Delete a scan report
```bash
curl -X DELETE http://localhost:5000/api/scans/<SCAN_ID> \
  -H "Authorization: Bearer <TOKEN>"
```

### Step 9: Verify CORS preflight
```bash
curl -X OPTIONS http://localhost:5000/api/scans \
  -i \
  -H "Origin: http://localhost:5173" \
  -H "Access-Control-Request-Method: GET" \
  -H "Access-Control-Request-Headers: Authorization"
```
*Verify response has status `204 No Content` and `Access-Control-Allow-Origin: http://localhost:5173`.*
