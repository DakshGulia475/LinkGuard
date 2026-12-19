import React from 'react';
import { AlertTriangle, AlertCircle, Info } from 'lucide-react';

function SeverityBadge({ severity }) {
  const sev = (severity || 'info').toLowerCase();

  let color = 'var(--color-risk-inconclusive)';
  let bg = 'var(--color-risk-inconclusive-bg)';
  let border = 'var(--color-risk-inconclusive-border)';
  let Icon = Info;

  if (sev === 'high') {
    color = 'var(--color-risk-high)';
    bg = 'var(--color-risk-high-bg)';
    border = 'var(--color-risk-high-border)';
    Icon = AlertCircle;
  } else if (sev === 'warning') {
    color = 'var(--color-risk-medium)';
    bg = 'var(--color-risk-medium-bg)';
    border = 'var(--color-risk-medium-border)';
    Icon = AlertTriangle;
  }

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '4px',
        padding: '2px 6px',
        borderRadius: 'var(--radius-sm)',
        fontSize: '0.6875rem',
        fontWeight: 600,
        textTransform: 'uppercase',
        color: color,
        backgroundColor: bg,
        border: `1px solid ${border}`,
        lineHeight: 1,
      }}
    >
      <Icon size={11} />
      {sev}
    </span>
  );
}

function SignalCategorySection({ title, signals = [] }) {
  if (!signals || signals.length === 0) {
    return (
      <div style={{ marginBottom: '16px' }}>
        <h4 style={{ fontSize: '0.875rem', marginBottom: '6px', color: 'var(--color-text-secondary)' }}>
          {title} (0)
        </h4>
        <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-muted)' }}>
          No specific signals flagged in this category.
        </p>
      </div>
    );
  }

  return (
    <div style={{ marginBottom: '16px' }}>
      <h4 style={{ fontSize: '0.875rem', marginBottom: '8px', color: 'var(--color-text-secondary)' }}>
        {title} ({signals.length})
      </h4>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {signals.map((signal, idx) => {
          const hasEvidence = signal.evidence && Object.keys(signal.evidence).length > 0;
          const points = typeof signal.points === 'number' ? signal.points : 0;
          return (
            <div
              key={`${signal.id || 'sig'}-${idx}`}
              style={{
                backgroundColor: 'var(--color-surface)',
                border: '1px solid var(--color-border)',
                borderRadius: 'var(--radius-md)',
                padding: '10px 12px',
                display: 'flex',
                flexDirection: 'column',
                gap: '6px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                  {signal.id}
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  {points > 0 && (
                    <span
                      className="mono"
                      style={{
                        fontSize: '0.6875rem',
                        fontWeight: 600,
                        padding: '2px 6px',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor: 'var(--color-risk-high-bg)',
                        color: 'var(--color-risk-high)',
                        border: '1px solid var(--color-risk-high-border)',
                      }}
                    >
                      +{points} pts
                    </span>
                  )}
                  <SeverityBadge severity={signal.severity} />
                </div>
              </div>

              <div style={{ fontSize: '0.875rem', color: 'var(--color-text-primary)', lineHeight: 1.4 }}>
                {signal.message}
              </div>

              {hasEvidence && (
                <div
                  style={{
                    backgroundColor: 'var(--color-surface-muted)',
                    border: '1px solid var(--color-border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    padding: '6px 8px',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.75rem',
                    color: 'var(--color-text-secondary)',
                    overflowWrap: 'anywhere',
                    wordBreak: 'break-all',
                  }}
                >
                  {JSON.stringify(signal.evidence, null, 2)}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function SignalsList({ signals }) {
  if (!signals) {
    return (
      <div className="card-muted" style={{ padding: '12px 16px', color: 'var(--color-text-secondary)' }}>
        No signal data available for this scan.
      </div>
    );
  }

  const {
    url = [],
    redirects = [],
    tls = [],
    http = [],
    reputation = [],
    domain = [],
    html = [],
  } = signals;

  return (
    <div>
      <SignalCategorySection title="URL & Hostname Signals" signals={url} />
      <SignalCategorySection title="Redirect Chain Signals" signals={redirects} />
      <SignalCategorySection title="TLS & Certificate Signals" signals={tls} />
      <SignalCategorySection title="HTTP & Inspection Signals" signals={http} />
      {reputation.length > 0 && (
        <SignalCategorySection title="Threat Intelligence Signals" signals={reputation} />
      )}
      {domain.length > 0 && (
        <SignalCategorySection title="Domain Age (RDAP) Signals" signals={domain} />
      )}
      {html.length > 0 && (
        <SignalCategorySection title="Static HTML Inspection Signals" signals={html} />
      )}
    </div>
  );
}
