import React from 'react';
import { ShieldAlert, Info } from 'lucide-react';
import DimensionBadge from './DimensionBadge.jsx';

export default function RejectedInputCard({ report }) {
  if (!report || !report.assessment) return null;

  const { assessment, signals = {} } = report;
  const allSignals = [
    ...(signals.url || []),
    ...(signals.redirects || []),
    ...(signals.tls || []),
    ...(signals.http || []),
  ];

  return (
    <div
      className="card"
      style={{
        marginTop: '14px',
        padding: '16px',
        borderColor: 'var(--color-risk-medium-border)',
        backgroundColor: 'var(--color-risk-medium-bg)',
        display: 'flex',
        flexDirection: 'column',
        gap: '12px',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, color: 'var(--color-text-primary)', fontSize: '0.9375rem' }}>
          <ShieldAlert size={18} style={{ color: 'var(--color-risk-medium)' }} />
          <span>Input Rejected Before Network Inspection</span>
        </div>
        <span style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>
          Not persisted as a scan
        </span>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
        <DimensionBadge dimension="threatRisk" value={assessment.threatRisk} showPrefix />
        <DimensionBadge dimension="securityPosture" value={assessment.securityPosture} showPrefix />
        <DimensionBadge dimension="inspectionConfidence" value={assessment.inspectionConfidence} showPrefix />
        <DimensionBadge dimension="policyStatus" value={assessment.policyStatus} showPrefix />
      </div>

      <div style={{ fontSize: '0.875rem', color: 'var(--color-text-primary)', lineHeight: 1.5 }}>
        {assessment.policyExplanation || assessment.summary}
      </div>

      {assessment.threatScore > 0 && (
        <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
          Static Threat Score: <strong>{assessment.threatScore} / 100</strong>
        </div>
      )}

      {allSignals.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          {allSignals.map((sig, idx) => (
            <div
              key={sig.id || idx}
              style={{
                backgroundColor: 'var(--color-surface)',
                border: '1px solid var(--color-border)',
                borderRadius: 'var(--radius-sm)',
                padding: '8px 10px',
                fontSize: '0.8125rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', marginBottom: '2px' }}>
                <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                  {sig.id}
                </span>
                {sig.points > 0 && (
                  <span className="mono" style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-risk-high)' }}>
                    +{sig.points} pts
                  </span>
                )}
              </div>
              <div>{sig.message}</div>
            </div>
          ))}
        </div>
      )}

      <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>
        <Info size={13} />
        <span>No DNS lookup or HTTP request was executed, and embedded credentials are never transmitted.</span>
      </div>
    </div>
  );
}
