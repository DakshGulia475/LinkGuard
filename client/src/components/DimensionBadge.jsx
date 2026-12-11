import React from 'react';
import {
  getThreatRiskMeta,
  getSecurityPostureMeta,
  getConfidenceMeta,
  getPolicyStatusMeta,
} from '../utils/formatters.js';

export default function DimensionBadge({ dimension, value, showPrefix = false, size = 'md' }) {
  let meta;
  if (dimension === 'threatRisk') meta = getThreatRiskMeta(value);
  else if (dimension === 'securityPosture') meta = getSecurityPostureMeta(value);
  else if (dimension === 'inspectionConfidence') meta = getConfidenceMeta(value);
  else if (dimension === 'policyStatus') meta = getPolicyStatusMeta(value);
  else meta = getThreatRiskMeta(value);

  const isLarge = size === 'lg';
  const text = showPrefix ? meta.display : meta.label;

  return (
    <span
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
        whiteSpace: 'nowrap',
      }}
      aria-label={`${dimension}: ${meta.label}`}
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
      {text}
    </span>
  );
}
