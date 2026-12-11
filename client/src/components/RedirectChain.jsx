import React from 'react';
import { ArrowRight, CornerDownRight } from 'lucide-react';
import { getHttpStatusText } from '../utils/formatters.js';

export default function RedirectChain({ redirectCount, redirectChain = [] }) {
  if (!redirectChain || redirectChain.length === 0) {
    return (
      <div className="card-muted" style={{ padding: '12px 16px', color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>
        Direct inspection. No intermediate redirect hops were encountered.
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', marginBottom: '4px' }}>
        Traversed {redirectChain.length} {redirectChain.length === 1 ? 'hop' : 'hops'}
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {redirectChain.map((hop, index) => (
          <div
            key={index}
            style={{
              backgroundColor: 'var(--color-surface)',
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-md)',
              padding: '12px',
              display: 'flex',
              flexDirection: 'column',
              gap: '6px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
              <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-secondary)' }}>
                Hop #{index + 1}
              </span>
              <span
                style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.75rem',
                  fontWeight: 600,
                  padding: '2px 6px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--color-risk-medium-bg)',
                  color: 'var(--color-risk-medium)',
                  border: '1px solid var(--color-risk-medium-border)',
                }}
              >
                HTTP {hop.statusCode} — {getHttpStatusText(hop.statusCode)}
              </span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.8125rem' }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: '6px' }}>
                <span style={{ color: 'var(--color-text-muted)', fontSize: '0.75rem', width: '36px', flexShrink: 0 }}>
                  From:
                </span>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--color-text-primary)',
                    wordBreak: 'break-all',
                    overflowWrap: 'anywhere',
                  }}
                >
                  {hop.from}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: '6px' }}>
                <span style={{ color: 'var(--color-text-muted)', fontSize: '0.75rem', width: '36px', flexShrink: 0 }}>
                  To:
                </span>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--color-action)',
                    fontWeight: 500,
                    wordBreak: 'break-all',
                    overflowWrap: 'anywhere',
                  }}
                >
                  {hop.to}
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
