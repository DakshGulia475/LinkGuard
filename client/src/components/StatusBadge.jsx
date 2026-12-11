import React from 'react';

export default function StatusBadge({ status }) {
  const normalized = (status || 'unknown').toLowerCase();
  
  let label = 'Unknown';
  let color = 'var(--color-text-secondary)';
  let bg = 'var(--color-surface-muted)';
  let border = 'var(--color-border)';

  if (normalized === 'completed') {
    label = 'Completed';
    color = 'var(--color-action)';
    bg = 'var(--color-action-light)';
    border = 'var(--color-action)';
  } else if (normalized === 'partial') {
    label = 'Partial Inspection';
    color = 'var(--color-risk-medium)';
    bg = 'var(--color-risk-medium-bg)';
    border = 'var(--color-risk-medium-border)';
  } else if (normalized === 'inconclusive') {
    label = 'Inconclusive';
    color = 'var(--color-risk-inconclusive)';
    bg = 'var(--color-risk-inconclusive-bg)';
    border = 'var(--color-risk-inconclusive-border)';
  }

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        padding: '2px 8px',
        backgroundColor: bg,
        color: color,
        border: `1px solid ${border}`,
        borderRadius: 'var(--radius-sm)',
        fontSize: '0.75rem',
        fontWeight: 500,
        lineHeight: 1.2,
      }}
    >
      {label}
    </span>
  );
}
