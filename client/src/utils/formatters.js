/**
 * Format ISO date string into human readable technical date.
 */
export function formatDate(isoString) {
  if (!isoString) return '—';
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return '—';
  }
}

/**
 * Format relative time (e.g., '5m ago', '2h ago').
 */
export function formatRelativeTime(isoString) {
  if (!isoString) return '';
  try {
    const d = new Date(isoString);
    const diffMs = Date.now() - d.getTime();
    if (diffMs < 0) return 'just now';
    const diffSec = Math.floor(diffMs / 1000);
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHours = Math.floor(diffMin / 60);
    if (diffHours < 24) return `${diffHours}h ago`;
    const diffDays = Math.floor(diffHours / 24);
    return `${diffDays}d ago`;
  } catch {
    return '';
  }
}

/**
 * Format bytes into human-readable B / KB / MB.
 */
export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return '0 B';
  if (typeof bytes !== 'number' || isNaN(bytes)) return '0 B';
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Common HTTP Status descriptions.
 */
export function getHttpStatusText(status) {
  if (!status) return 'No Response';
  const codes = {
    200: 'OK',
    201: 'Created',
    204: 'No Content',
    300: 'Multiple Choices',
    301: 'Moved Permanently',
    302: 'Found (Temporary Redirect)',
    303: 'See Other',
    304: 'Not Modified',
    307: 'Temporary Redirect',
    308: 'Permanent Redirect',
    400: 'Bad Request',
    401: 'Unauthorized',
    403: 'Forbidden',
    404: 'Not Found',
    408: 'Request Timeout',
    410: 'Gone',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
  };
  return codes[status] || 'HTTP Response';
}

/**
 * V2 Dimension 1: Threat Risk metadata.
 */
export function getThreatRiskMeta(threatRisk) {
  switch ((threatRisk || 'UNKNOWN').toUpperCase()) {
    case 'LOW':
      return {
        label: 'LOW',
        display: 'Threat: LOW',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
        description: 'Heuristic threat score is 0–24 with HIGH confidence and ALLOWED policy. LOW does not mean guaranteed safe.',
      };
    case 'MEDIUM':
      return {
        label: 'MEDIUM',
        display: 'Threat: MEDIUM',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
        description: 'Heuristic threat score is 25–49. Suspicious URL or redirect indicators were observed.',
      };
    case 'HIGH':
      return {
        label: 'HIGH',
        display: 'Threat: HIGH',
        color: 'var(--color-risk-high)',
        bg: 'var(--color-risk-high-bg)',
        border: 'var(--color-risk-high-border)',
        description: 'Heuristic threat score is 50–79. Multiple high-concern indicators were observed.',
      };
    case 'CRITICAL':
      return {
        label: 'CRITICAL',
        display: 'Threat: CRITICAL',
        color: 'var(--color-risk-critical)',
        bg: 'var(--color-risk-critical-bg)',
        border: 'var(--color-risk-critical-border)',
        description: 'Heuristic threat score is 80–100. Severe deception or redirect indicators were observed.',
      };
    case 'UNKNOWN':
    default:
      return {
        label: 'UNKNOWN',
        display: 'Threat: UNKNOWN',
        color: 'var(--color-risk-inconclusive)',
        bg: 'var(--color-risk-inconclusive-bg)',
        border: 'var(--color-risk-inconclusive-border)',
        description: 'Inspection did not reach HIGH confidence under ALLOWED policy. Inconclusive results must never be presented as safe.',
      };
  }
}

/**
 * V2 Dimension 2: Security Posture metadata.
 */
export function getSecurityPostureMeta(posture) {
  switch ((posture || 'UNKNOWN').toUpperCase()) {
    case 'STRONG':
      return {
        label: 'STRONG',
        display: 'Posture: STRONG',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
        description: 'HTTPS HTML document scored 85–100 across transport and security headers. Strong security does not guarantee the site is benign.',
      };
    case 'MODERATE':
      return {
        label: 'MODERATE',
        display: 'Posture: MODERATE',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
        description: 'HTTPS HTML document scored 55–84; one or more hardening headers are missing.',
      };
    case 'WEAK':
      return {
        label: 'WEAK',
        display: 'Posture: WEAK',
        color: 'var(--color-risk-high)',
        bg: 'var(--color-risk-high-bg)',
        border: 'var(--color-risk-high-border)',
        description: 'Unencrypted HTTP contact, HTTPS-to-HTTP downgrade, TLS failure, or HTML header score below 55.',
      };
    case 'NOT_APPLICABLE':
      return {
        label: 'NOT APPLICABLE',
        display: 'Posture: N/A',
        color: 'var(--color-risk-inconclusive)',
        bg: 'var(--color-risk-inconclusive-bg)',
        border: 'var(--color-risk-inconclusive-border)',
        description: 'Document security-header posture does not apply to non-HTML APIs, binary payloads, 204/304, or 404/410/5xx/unhandled 3xx responses.',
      };
    case 'UNKNOWN':
    default:
      return {
        label: 'UNKNOWN',
        display: 'Posture: UNKNOWN',
        color: 'var(--color-risk-inconclusive)',
        bg: 'var(--color-risk-inconclusive-bg)',
        border: 'var(--color-risk-inconclusive-border)',
        description: 'Security posture could not be determined due to no destination contact, mid-chain termination, or 401/403/429 access restriction.',
      };
  }
}

/**
 * V2 Dimension 3: Inspection Confidence metadata.
 */
export function getConfidenceMeta(confidence) {
  switch ((confidence || 'NONE').toUpperCase()) {
    case 'HIGH':
      return {
        label: 'HIGH',
        display: 'Confidence: HIGH',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
      };
    case 'LIMITED':
      return {
        label: 'LIMITED',
        display: 'Confidence: LIMITED',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
      };
    case 'NONE':
    default:
      return {
        label: 'NONE',
        display: 'Confidence: NONE',
        color: 'var(--color-risk-inconclusive)',
        bg: 'var(--color-risk-inconclusive-bg)',
        border: 'var(--color-risk-inconclusive-border)',
      };
  }
}

/**
 * V2 Dimension 4: SSRF / Input Policy metadata.
 */
export function getPolicyStatusMeta(policyStatus) {
  switch ((policyStatus || 'ALLOWED').toUpperCase()) {
    case 'ALLOWED':
      return {
        label: 'ALLOWED',
        display: 'Policy: ALLOWED',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
      };
    case 'BLOCKED_SSRF':
      return {
        label: 'BLOCKED SSRF',
        display: 'Policy: BLOCKED SSRF',
        color: 'var(--color-risk-high)',
        bg: 'var(--color-risk-high-bg)',
        border: 'var(--color-risk-high-border)',
      };
    case 'REJECTED_INPUT':
    default:
      return {
        label: 'REJECTED INPUT',
        display: 'Policy: REJECTED INPUT',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
      };
  }
}

export function formatTransitionType(type) {
  const map = {
    same_domain: 'Same Registrable Domain',
    cross_domain: 'Cross-Domain',
    domain_to_ip: 'Domain → Public IP',
    ip_to_domain: 'Public IP → Domain',
    same_public_ip: 'Same Public IP',
    different_public_ip: 'Different Public IP',
    prohibited_destination: 'Prohibited / Private Target (SSRF Blocked)',
  };
  return map[type] || type || 'Redirect';
}

export function formatBodyStatus(status) {
  const map = {
    full: 'Full body read (within 64 KB limit)',
    truncated: 'Truncated at 64 KB limit (metadata intact)',
    not_read: 'Body not read (metadata only / empty status)',
  };
  return map[status] || status || 'Unknown';
}

/**
 * Extract hostname safely without throwing.
 */
export function extractHostname(url) {
  try {
    const parsed = new URL(url);
    return parsed.hostname;
  } catch {
    return url;
  }
}

export function getReputationMeta(status) {
  switch ((status || 'not_checked').toLowerCase()) {
    case 'malicious':
      return {
        label: 'MALICIOUS',
        color: 'var(--color-risk-critical)',
        bg: 'var(--color-risk-critical-bg)',
        border: 'var(--color-risk-critical-border)',
        description: 'Confirmed malicious by external threat intelligence.',
      };
    case 'suspicious':
      return {
        label: 'SUSPICIOUS',
        color: 'var(--color-risk-high)',
        bg: 'var(--color-risk-high-bg)',
        border: 'var(--color-risk-high-border)',
        description: 'Flagged as suspicious by external threat intelligence.',
      };
    case 'clean':
      return {
        label: 'CLEAN (NO MATCHES)',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
        description: 'Checked providers reported no known matches. Clean reputation does not guarantee safety.',
      };
    case 'unavailable':
      return {
        label: 'UNAVAILABLE',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
        description: 'One or more external threat intelligence providers were unavailable. Unavailability is never treated as clean.',
      };
    case 'not_checked':
    default:
      return {
        label: 'NOT CHECKED',
        color: 'var(--color-text-secondary)',
        bg: 'var(--color-surface-muted)',
        border: 'var(--color-border)',
        description: 'No third-party threat intelligence or URL reputation provider was consulted.',
      };
  }
}

/**
 * Validates that a scan record satisfies the Risk Classification V2 schema.
 * Legacy V1 scan records are retired by backend API policy (HTTP 422).
 */
export function isValidV2ScanReport(scan) {
  if (!scan || typeof scan !== 'object') return false;
  const a = scan.assessment;
  return Boolean(
    scan.schemaVersion === 2 &&
    a &&
    a.threatRisk &&
    a.securityPosture &&
    a.inspectionConfidence &&
    a.policyStatus &&
    typeof a.threatScore === 'number'
  );
}
