import React from 'react';
import { getHttpStatusText, formatTransitionType } from '../utils/formatters.js';

function StatusChip({ label, tone = 'neutral' }) {
  const styles = {
    good: { color: 'var(--color-risk-low)', bg: 'var(--color-risk-low-bg)', border: 'var(--color-risk-low-border)' },
    warn: { color: 'var(--color-risk-medium)', bg: 'var(--color-risk-medium-bg)', border: 'var(--color-risk-medium-border)' },
    bad: { color: 'var(--color-risk-high)', bg: 'var(--color-risk-high-bg)', border: 'var(--color-risk-high-border)' },
    neutral: { color: 'var(--color-text-secondary)', bg: 'var(--color-surface-muted)', border: 'var(--color-border)' },
  }[tone];

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        padding: '2px 7px',
        borderRadius: 'var(--radius-sm)',
        fontSize: '0.75rem',
        fontWeight: 500,
        fontFamily: 'var(--font-mono)',
        color: styles.color,
        backgroundColor: styles.bg,
        border: `1px solid ${styles.border}`,
      }}
    >
      {label}
    </span>
  );
}

export default function RedirectChain({
  redirectCount = 0,
  hopTelemetry = [],
  redirectTransitions = [],
}) {
  if (!Array.isArray(hopTelemetry) || hopTelemetry.length === 0) {
    return (
      <div className="card-muted" style={{ padding: '12px 16px', color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>
        Direct inspection. No intermediate redirect hops were encountered.
      </div>
    );
  }

  const hasTransitions = Array.isArray(redirectTransitions) && redirectTransitions.length > 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
        Recorded {hopTelemetry.length} {hopTelemetry.length === 1 ? 'hop' : 'hops'} ({redirectCount} {redirectCount === 1 ? 'redirect' : 'redirects'})
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {hopTelemetry.map((hop, index) => {
          const transition = hasTransitions ? redirectTransitions[index] : null;
          const tlsLabel =
            hop.tlsVerified === null
              ? (hop.protocol === 'http:' ? 'TLS: N/A (HTTP)' : 'TLS: Not Attempted')
              : hop.tlsVerified
                ? 'TLS: Verified'
                : 'TLS: Failed';
          const tlsTone =
            hop.tlsVerified === true ? 'good' : hop.tlsVerified === false ? 'bad' : 'neutral';

          return (
            <React.Fragment key={index}>
              <div
                style={{
                  backgroundColor: 'var(--color-surface)',
                  border: `1px solid ${hop.failureCategory ? 'var(--color-risk-high-border)' : 'var(--color-border)'}`,
                  borderRadius: 'var(--radius-md)',
                  padding: '12px 14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--color-text-primary)' }}>
                      Hop #{index + 1}
                    </span>
                    <StatusChip
                      label={(hop.protocol || 'unknown').replace(':', '').toUpperCase()}
                      tone={hop.protocol === 'https:' ? 'good' : hop.protocol === 'http:' ? 'warn' : 'neutral'}
                    />
                    {hop.isFinalDestination && (
                      <StatusChip label="Final Hop" tone="neutral" />
                    )}
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                    {hop.statusCode ? (
                      <StatusChip
                        label={`HTTP ${hop.statusCode} ${getHttpStatusText(hop.statusCode)}`}
                        tone={hop.statusCode >= 500 ? 'bad' : hop.statusCode >= 400 || hop.redirectStatus ? 'warn' : 'good'}
                      />
                    ) : (
                      <StatusChip label={hop.failureCategory || 'No HTTP Response'} tone="bad" />
                    )}
                  </div>
                </div>

                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8125rem', color: 'var(--color-text-primary)', wordBreak: 'break-all', overflowWrap: 'anywhere' }}>
                  {hop.normalizedUrl || hop.requestedUrl}
                </div>

                {hop.requestedUrl && hop.normalizedUrl && hop.requestedUrl !== hop.normalizedUrl && (
                  <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                    Requested: {hop.requestedUrl}
                  </div>
                )}

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  <StatusChip
                    label={hop.dnsResolved ? `DNS: Resolved${hop.pinnedIp ? ` (${hop.pinnedIp})` : ''}` : 'DNS: Not Resolved'}
                    tone={hop.dnsResolved ? 'good' : 'bad'}
                  />
                  <StatusChip
                    label={hop.tcpConnected ? 'TCP: Connected' : 'TCP: Not Connected'}
                    tone={hop.tcpConnected ? 'good' : 'bad'}
                  />
                  <StatusChip label={tlsLabel} tone={tlsTone} />
                  <StatusChip
                    label={hop.destinationContacted ? 'Contacted: Yes' : 'Contacted: No'}
                    tone={hop.destinationContacted ? 'good' : 'warn'}
                  />
                  {hop.httpResponseReceived && (
                    <StatusChip
                      label={`Body: ${hop.responseBodyStatus || 'not_read'}`}
                      tone="neutral"
                    />
                  )}
                </div>

                {hop.failureCategory && (
                  <div style={{ fontSize: '0.8125rem', color: 'var(--color-risk-high)' }}>
                    Failure ({hop.failureCategory}): {hop.failureMessage || 'Inspection halted at this hop.'}
                  </div>
                )}

                {hop.locationTarget && (
                  <div style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                    Location target → {hop.locationTarget}
                  </div>
                )}
              </div>

              {transition && (
                <div
                  style={{
                    marginLeft: '16px',
                    padding: '8px 12px',
                    borderLeft: '2px solid var(--color-border)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '8px',
                    flexWrap: 'wrap',
                    fontSize: '0.75rem',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                    <StatusChip
                      label={formatTransitionType(transition.transitionType)}
                      tone={
                        transition.transitionType === 'same_domain' || transition.transitionType === 'same_public_ip'
                          ? 'good'
                          : transition.transitionType === 'prohibited_destination'
                            ? 'bad'
                            : 'warn'
                      }
                    />
                    {transition.isDowngrade && (
                      <StatusChip label="HTTPS → HTTP Downgrade" tone="bad" />
                    )}
                    {transition.isUpgrade && (
                      <StatusChip label="HTTP → HTTPS Upgrade" tone="neutral" />
                    )}
                    {transition.exemptedShortenerTransition && (
                      <StatusChip label="Shortener Handoff (Exempt)" tone="neutral" />
                    )}
                    {transition.repeatedTargetSkipped && (
                      <StatusChip label="Repeated Host (Deduplicated)" tone="neutral" />
                    )}
                  </div>
                  <span className="mono" style={{ color: transition.pointsAwarded > 0 ? 'var(--color-risk-high)' : 'var(--color-text-muted)', fontWeight: 600 }}>
                    {transition.pointsAwarded > 0 ? `+${transition.pointsAwarded} pts` : '0 pts'}
                  </span>
                </div>
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
}
