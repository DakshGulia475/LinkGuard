import React, { useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Search, ArrowRight, Shield, AlertTriangle, CheckCircle, Info } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import ErrorMessage from '../components/ErrorMessage.jsx';

export default function ScannerPage() {
  const navigate = useNavigate();
  const location = useLocation();

  const [url, setUrl] = useState(location.state?.prefillUrl || '');
  const [error, setError] = useState('');
  const [isScanning, setIsScanning] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    const trimmed = url.trim();
    if (!trimmed) {
      setError('A valid URL is required.');
      return;
    }

    if (!/^https?:\/\//i.test(trimmed)) {
      setError('The URL must begin with an absolute protocol: http:// or https://');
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
      setError(err.message || 'Inspection failed. Please verify the URL.');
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
          Submit any target URL for deep security inspection, redirect verification, and risk evaluation.
        </p>
      </div>

      <div className="card" style={{ padding: '24px' }}>
        <ErrorMessage message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit}>
          <div className="form-group" style={{ marginBottom: '16px' }}>
            <label htmlFor="scan-url-input" className="form-label">
              Destination URL (HTTP / HTTPS)
            </label>
            <div style={{ position: 'relative' }}>
              <input
                id="scan-url-input"
                type="url"
                value={url}
                onChange={(e) => {
                  setUrl(e.target.value);
                  if (error) setError('');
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
              Embedded credentials (username:password@) are automatically sanitized and never stored.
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
      </div>

      {/* Technical Checks Card */}
      <div className="card" style={{ padding: '20px' }}>
        <h3 style={{ fontSize: '0.9375rem', fontWeight: 600, marginBottom: '14px' }}>
          Verification Pipeline
        </h3>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>SSRF & IP Pinning:</strong> Destination host is resolved against DNS; private IPv4/IPv6 ranges (RFC 1918, loopback, link-local) are strictly prohibited before opening TCP sockets.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Redirect Traversal:</strong> HTTP 3xx responses are inspected step-by-step up to 5 hops, detecting circular redirects and cross-host transitions.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <CheckCircle size={16} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Defensive Header Audit:</strong> Checks for presence of HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <Info size={16} style={{ color: 'var(--color-text-muted)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong style={{ color: 'var(--color-text-primary)' }}>Honest Assessment:</strong> Inspection failures or unresolvable domains produce an inconclusive classification rather than false safe or malicious verdicts.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
