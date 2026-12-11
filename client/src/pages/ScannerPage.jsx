import React, { useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Search, Shield, CheckCircle, Info } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import ErrorMessage from '../components/ErrorMessage.jsx';
import RejectedInputCard from '../components/RejectedInputCard.jsx';

const DEV_HIGH_RISK_FIXTURE_URL =
  'https://demo-user:fixture-pass@sub1.sub2.sub3.xn--lg-fixture-0qa.example.com/dev-fixture/start';

export default function ScannerPage() {
  const navigate = useNavigate();
  const location = useLocation();

  const [url, setUrl] = useState(location.state?.prefillUrl || '');
  const [error, setError] = useState('');
  const [rejectedReport, setRejectedReport] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setRejectedReport(null);

    const trimmed = url.trim();
    if (!trimmed) {
      setError('A valid URL is required.');
      return;
    }

    setIsScanning(true);
    try {
      const report = await scanApi.checkUrl(trimmed);
      if (report?.id) {
        navigate(`/scans/${report.id}`);
      } else {
        throw new Error('Inspection completed, but scan ID is missing.');
      }
    } catch (err) {
      if (err.data?.assessment?.policyStatus === 'REJECTED_INPUT') {
        setRejectedReport(err.data);
      } else {
        setError(err.message || 'Inspection failed. Please verify the URL.');
      }
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div style={{ maxWidth: '780px', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div>
        <h1 style={{ fontSize: '1.375rem', fontWeight: 600, marginBottom: '6px' }}>
          URL Security Scanner
        </h1>
        <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Submit any target URL for SSRF-protected inspection across Threat Risk, Website Security Posture, Inspection Confidence, and Policy.
        </p>
      </div>

      <div className="card" style={{ padding: '24px' }}>
        <ErrorMessage message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group" style={{ marginBottom: '16px' }}>
            <label htmlFor="scan-url-input" className="form-label">
              Destination URL (HTTP / HTTPS)
            </label>
            <div style={{ position: 'relative' }}>
              <input
                id="scan-url-input"
                type="text"
                value={url}
                onChange={(e) => {
                  setUrl(e.target.value);
                  if (error) setError('');
                  if (rejectedReport) setRejectedReport(null);
                }}
                placeholder="https://example.com/path"
                disabled={isScanning}
                className="form-input"
                style={{
                  paddingLeft: '38px',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.9375rem',
                }}
              />
              <Search
                size={18}
                style={{
                  position: 'absolute',
                  left: '12px',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--color-text-muted)',
                  pointerEvents: 'none',
                }}
              />
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginTop: '4px' }}>
              Embedded credentials (username:password@) are rejected before inspection, never transmitted, and never stored.
            </div>
          </div>

          <button
            type="submit"
            disabled={isScanning}
            className="btn btn-primary btn-block"
            style={{ minHeight: '44px', fontWeight: 600 }}
          >
            {isScanning ? 'Executing Security Analysis...' : (
              <>
                <Shield size={16} />
                <span>Start Security Inspection</span>
              </>
            )}
          </button>
        </form>

        {rejectedReport && <RejectedInputCard report={rejectedReport} />}
      </div>

      {import.meta.env.DEV && (
        <div
          className="card"
          style={{
            padding: '16px 20px',
            borderColor: 'var(--color-risk-high-border)',
            backgroundColor: 'var(--color-risk-high-bg)',
            display: 'flex',
            flexDirection: 'column',
            gap: '10px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--color-risk-high)' }}>
              DEV ONLY — Temporary HIGH-RISK Integration Fixture (Score 55)
            </span>
            <button
              type="button"
              onClick={() => {
                setUrl(DEV_HIGH_RISK_FIXTURE_URL);
                setError('');
                setRejectedReport(null);
              }}
              className="btn btn-secondary"
              style={{ padding: '4px 10px', minHeight: '32px', fontSize: '0.75rem' }}
            >
              Fill Fixture URL
            </button>
          </div>
          <div className="code-box" style={{ fontSize: '0.75rem' }}>
            {DEV_HIGH_RISK_FIXTURE_URL}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)', lineHeight: 1.45 }}>
            Available only in development when <code className="mono">ENABLE_DEV_RISK_FIXTURE=true</code> and <code className="mono">NODE_ENV !== &quot;production&quot;</code>. Exercises the real scoring, persistence, and report pipeline against a local-only fixture without relaxing SSRF protections for any other URL.
          </div>
        </div>
      )}

      {/* Technical Checks Card */}
      <div className="card" style={{ padding: '20px' }}>
        <h3 style={{ fontSize: '0.9375rem', fontWeight: 600, marginBottom: '14px' }}>
          Verification Pipeline (Risk Classification V2)
        </h3>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>SSRF & IP Pinning:</strong> Destination host is resolved against DNS; private IPv4/IPv6 ranges (RFC 1918, loopback, link-local) and internal hostnames are blocked before opening TCP sockets.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Per-Hop Telemetry & Redirect Classification:</strong> HTTP 3xx responses are traced hop-by-hop up to 5 redirects using Public Suffix List registrable-domain comparison, detecting downgrades, domain-to-IP jumps, loops, and shortener handoffs.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Independent Security Posture:</strong> Evaluates transport security and HTML response headers (HSTS, CSP, frame-ancestors/XFO, XCTO, Referrer-Policy, Permissions-Policy) independently of threat risk.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <Info size={16} style={{ color: 'var(--color-text-muted)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Honest Scope:</strong> External threat reputation is not checked. LOW threat risk is not a guarantee of safety, and inconclusive inspections are never presented as safe.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
