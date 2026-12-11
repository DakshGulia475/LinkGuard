import React from 'react';
import { ShieldCheck, Minus } from 'lucide-react';

const HEADER_DEFINITIONS = [
  {
    key: 'strictTransportSecurity',
    headerName: 'Strict-Transport-Security',
    label: 'Strict-Transport-Security (HSTS)',
    deduction: -15,
    description: 'Enforces encrypted HTTPS connections and mitigates downgrade attacks.',
  },
  {
    key: 'contentSecurityPolicy',
    headerName: 'Content-Security-Policy',
    label: 'Content-Security-Policy (CSP)',
    deduction: -20,
    description: 'Restricts authorized scripts and resources to prevent XSS attacks.',
  },
  {
    key: 'xContentTypeOptions',
    headerName: 'X-Content-Type-Options',
    label: 'X-Content-Type-Options',
    deduction: -10,
    description: 'Prevents MIME-type sniffing by browsers.',
  },
  {
    key: 'xFrameOptions',
    headerName: 'X-Frame-Options',
    label: 'X-Frame-Options',
    deduction: -10,
    description: 'Prevents unauthorized framing and clickjacking attacks (or equivalent CSP frame-ancestors).',
  },
  {
    key: 'referrerPolicy',
    headerName: 'Referrer-Policy',
    label: 'Referrer-Policy',
    deduction: -5,
    description: 'Controls referrer information sent in HTTP request headers.',
  },
  {
    key: 'permissionsPolicy',
    headerName: 'Permissions-Policy',
    label: 'Permissions-Policy',
    deduction: -5,
    description: 'Restricts browser device features (camera, microphone, geolocation).',
  },
];

export default function SecurityHeaders({
  securityHeaders,
  securityPosture,
  securityPostureScore,
  securityPostureDeductions = [],
}) {
  if (!securityHeaders || typeof securityHeaders !== 'object') {
    return (
      <div className="card-muted" style={{ padding: '12px 16px', color: 'var(--color-text-secondary)' }}>
        Security headers data unavailable for this response.
      </div>
    );
  }

  const presentCount = HEADER_DEFINITIONS.filter((def) => !!securityHeaders[def.key]).length;
  const deductionMap = new Map(
    (securityPostureDeductions || []).map((d) => [d.header, d.points])
  );
  const cspFrameAncestors = Boolean(securityHeaders.cspHasFrameAncestors);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <span style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Standard Security Headers ({presentCount}/{HEADER_DEFINITIONS.length} active)
        </span>
        {typeof securityPostureScore === 'number' && (
          <span className="mono" style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--color-text-primary)' }}>
            Document Header Score: {securityPostureScore} / 100
          </span>
        )}
      </div>

      {securityPosture === 'NOT_APPLICABLE' && (
        <div className="card-muted" style={{ padding: '10px 12px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
          Document security-header penalties are not applied to non-HTML APIs, binary payloads, 204/304, or error responses.
        </div>
      )}

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '10px',
        }}
      >
        {HEADER_DEFINITIONS.map((def) => {
          const isEnabled = !!securityHeaders[def.key];
          const isEquivalent = def.key === 'xFrameOptions' && !isEnabled && cspFrameAncestors;
          const deductionPts = deductionMap.get(def.headerName);

          return (
            <div
              key={def.key}
              style={{
                backgroundColor: 'var(--color-surface)',
                border: `1px solid ${isEnabled || isEquivalent ? 'var(--color-border)' : 'var(--color-border-subtle)'}`,
                borderRadius: 'var(--radius-md)',
                padding: '12px 14px',
                display: 'flex',
                flexDirection: 'column',
                gap: '4px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                <span style={{ fontWeight: 600, fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }}>
                  {def.headerName}
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  {typeof deductionPts === 'number' && (
                    <span className="mono" style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-risk-high)' }}>
                      {deductionPts} pts
                    </span>
                  )}
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px',
                      fontSize: '0.75rem',
                      fontWeight: 500,
                      color: isEnabled || isEquivalent ? 'var(--color-risk-low)' : 'var(--color-text-muted)',
                      backgroundColor: isEnabled || isEquivalent ? 'var(--color-risk-low-bg)' : 'var(--color-surface-muted)',
                      padding: '2px 6px',
                      borderRadius: 'var(--radius-sm)',
                    }}
                  >
                    {isEnabled ? (
                      <>
                        <ShieldCheck size={12} /> Present
                      </>
                    ) : isEquivalent ? (
                      <>
                        <ShieldCheck size={12} /> CSP frame-ancestors
                      </>
                    ) : (
                      <>
                        <Minus size={12} /> Missing
                      </>
                    )}
                  </span>
                </div>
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
