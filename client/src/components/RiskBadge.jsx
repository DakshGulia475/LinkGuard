import React from 'react';
import { getRiskLevelMeta } from '../utils/formatters.js';

export default function RiskBadge({ riskLevel, size = 'md' }) {
  const meta = getRiskLevelMeta(riskLevel);
  const isLarge = size === 'lg';

  return (
    <span
      className={`risk-badge risk-badge-${(riskLevel || 'inconclusive').toLowerCase()} ${isLarge ? 'risk-badge-lg' : ''}`}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: isLarge ? '8px' : '6px',
        padding: isLarge ? '6px 12px' : '3px 8px',
        backgroundColor: meta.bg,
        color: meta.color,
        border: `1px solid ${meta.border}`,
        borderRadius: 'var(--radius-sm)',
        fontSize: isLarge ? '0.875rem' : '0.75rem',
        fontWeight: 600,
        letterSpacing: '0.02em',
        textTransform: 'uppercase',
        fontFamily: 'var(--font-sans)',
        lineHeight: 1.2,
      }}
      aria-label={`Risk level: ${meta.label}`}
    >
      <span
        style={{
          width: isLarge ? '8px' : '6px',
          height: isLarge ? '8px' : '6px',
          borderRadius: '50%',
          backgroundColor: meta.color,
          flexShrink: 0,
        }}
        aria-hidden="true"
      />
      {meta.label}
    </span>
  );
}
