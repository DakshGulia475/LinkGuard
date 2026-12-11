import React from 'react';
import { ShieldCheck, ShieldAlert, Minus } from 'lucide-react';

const HEADER_DEFINITIONS = [
  {
    key: 'strictTransportSecurity',
    label: 'Strict-Transport-Security (HSTS)',
    description: 'Enforces encrypted HTTPS connections and mitigates downgrade attacks.',
  },
  {
    key: 'contentSecurityPolicy',
    label: 'Content-Security-Policy (CSP)',
    description: 'Restricts authorized scripts and resources to prevent XSS attacks.',
  },
  {
    key: 'xContentTypeOptions',
    label: 'X-Content-Type-Options',
    description: 'Prevents MIME-type sniffing by browsers.',
  },
  {
    key: 'xFrameOptions',
    label: 'X-Frame-Options',
    description: 'Prevents unauthorized framing and clickjacking attacks.',
  },
  {
    key: 'referrerPolicy',
    label: 'Referrer-Policy',
    description: 'Controls referrer information sent in HTTP request headers.',
  },
  {
    key: 'permissionsPolicy',
    label: 'Permissions-Policy',
    description: 'Restricts browser device features (camera, microphone, geolocation).',
  },
];

export default function SecurityHeaders({ securityHeaders }) {
  if (!securityHeaders || typeof securityHeaders !== 'object') {
    return (
      <div className="card-muted" style={{ padding: '12px 16px', color: 'var(--color-text-secondary)' }}>
        Security headers data unavailable for this response.
      </div>
    );
  }

  const presentCount = HEADER_DEFINITIONS.filter((def) => !!securityHeaders[def.key]).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <span style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Standard Security Headers ({presentCount}/{HEADER_DEFINITIONS.length} active)
        </span>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '10px',
        }}
      >
        {HEADER_DEFINITIONS.map((def) => {
          const isEnabled = !!securityHeaders[def.key];
          return (
            <div
              key={def.key}
              style={{
                backgroundColor: 'var(--color-surface)',
                border: `1px solid ${isEnabled ? 'var(--color-border)' : 'var(--color-border-subtle)'}`,
                borderRadius: 'var(--radius-md)',
                padding: '12px 14px',
                display: 'flex',
                flexDirection: 'column',
                gap: '4px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <span style={{ fontWeight: 600, fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }}>
                  {def.label.split(' ')[0]}
                </span>
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontSize: '0.75rem',
                    fontWeight: 500,
                    color: isEnabled ? 'var(--color-risk-low)' : 'var(--color-text-muted)',
                    backgroundColor: isEnabled ? 'var(--color-risk-low-bg)' : 'var(--color-surface-muted)',
                    padding: '2px 6px',
                    borderRadius: 'var(--radius-sm)',
                  }}
                >
                  {isEnabled ? (
                    <>
                      <ShieldCheck size={12} /> Present
                    </>
                  ) : (
                    <>
                      <Minus size={12} /> Missing
                    </>
                  )}
                </span>
              </div>
              <p style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)', margin: 0 }}>
                {def.description}
              </p>
            </div>
          );
        })}
      </div>
    </div>
  );
}
