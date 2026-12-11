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
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
  };
  return codes[status] || 'HTTP Response';
}

/**
 * Standardized risk level metadata.
 */
export function getRiskLevelMeta(riskLevel) {
  switch ((riskLevel || '').toLowerCase()) {
    case 'low':
      return {
        label: 'Low Risk',
        className: 'risk-badge-low',
        color: 'var(--color-risk-low)',
        bg: 'var(--color-risk-low-bg)',
        border: 'var(--color-risk-low-border)',
        description: 'No severe risk or abnormal indicators detected in rule evaluation.',
      };
    case 'medium':
      return {
        label: 'Medium Risk',
        className: 'risk-badge-medium',
        color: 'var(--color-risk-medium)',
        bg: 'var(--color-risk-medium-bg)',
        border: 'var(--color-risk-medium-border)',
        description: 'Suspicious indicators, atypical redirects, or missing security safeguards.',
      };
    case 'high':
      return {
        label: 'High Risk',
        className: 'risk-badge-high',
        color: 'var(--color-risk-high)',
        bg: 'var(--color-risk-high-bg)',
        border: 'var(--color-risk-high-border)',
        description: 'High-concern indicators or dangerous private address redirection detected.',
      };
    case 'inconclusive':
    default:
      return {
        label: 'Inconclusive',
        className: 'risk-badge-inconclusive',
        color: 'var(--color-risk-inconclusive)',
        bg: 'var(--color-risk-inconclusive-bg)',
        border: 'var(--color-risk-inconclusive-border)',
        description: 'Inspection could not complete due to network errors, timeout, or unreachable target.',
      };
  }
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
