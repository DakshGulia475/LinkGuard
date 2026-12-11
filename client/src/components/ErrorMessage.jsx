import React from 'react';
import { AlertCircle, RefreshCw, X } from 'lucide-react';

export default function ErrorMessage({ message, onRetry = null, onDismiss = null }) {
  if (!message) return null;

  return (
    <div
      role="alert"
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        gap: '12px',
        padding: '12px 14px',
        backgroundColor: 'var(--color-risk-high-bg)',
        border: '1px solid var(--color-risk-high-border)',
        borderRadius: 'var(--radius-md)',
        color: 'var(--color-risk-high)',
        fontSize: '0.875rem',
        marginBottom: '16px',
        lineHeight: 1.45,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', flex: 1 }}>
        <AlertCircle size={18} style={{ flexShrink: 0, marginTop: '2px' }} />
        <span>{message}</span>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '4px', flexShrink: 0 }}>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="btn-subtle"
            style={{
              padding: '4px 8px',
              minHeight: '32px',
              fontSize: '0.75rem',
              fontWeight: 600,
              color: 'var(--color-risk-high)',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
            }}
          >
            <RefreshCw size={12} /> Retry
          </button>
        )}
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss error"
            className="btn-subtle"
            style={{
              padding: '4px',
              minHeight: '32px',
              minWidth: '32px',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--color-risk-high)',
            }}
          >
            <X size={14} />
          </button>
        )}
      </div>
    </div>
  );
}
