import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, ArrowRight, Lock, CheckCircle2, AlertTriangle, Terminal, Search } from 'lucide-react';
import Navbar from '../components/Navbar.jsx';
import { useAuth } from '../hooks/useAuth.js';
import { scanApi } from '../api/scanApi.js';
import ErrorMessage from '../components/ErrorMessage.jsx';
import RejectedInputCard from '../components/RejectedInputCard.jsx';

export default function LandingPage() {
  const { isAuthenticated } = useAuth();
  const navigate = useNavigate();
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const [rejectedReport, setRejectedReport] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setRejectedReport(null);

    const trimmed = url.trim();
    if (!trimmed) {
      setError('Please provide a URL to inspect.');
      return;
    }

    if (!isAuthenticated) {
      if (!/^https?:\/\//i.test(trimmed)) {
        setError('URL must begin with http:// or https://');
        return;
      }
      // If not authenticated, redirect to register with intended URL
      navigate('/register', { state: { prefillUrl: trimmed } });
      return;
    }

    setIsScanning(true);
    try {
      const report = await scanApi.checkUrl(trimmed);
      if (report?.id) {
        navigate(`/scans/${report.id}`);
      } else {
        throw new Error('Scan completed but report ID was missing.');
      }
    } catch (err) {
      if (err.data?.assessment?.policyStatus === 'REJECTED_INPUT') {
        setRejectedReport(err.data);
      } else {
        setError(err.message || 'Inspection failed. Please verify the URL and try again.');
      }
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', backgroundColor: 'var(--color-bg)' }}>
      <Navbar />

      <main style={{ flex: 1 }}>
        {/* Hero Section */}
        <section
          style={{
            padding: '56px 16px 48px',
            borderBottom: '1px solid var(--color-border)',
            backgroundColor: 'var(--color-surface)',
          }}
        >
          <div className="container" style={{ maxWidth: '780px', textAlign: 'center' }}>
            <div
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '4px 10px',
                borderRadius: 'var(--radius-full)',
                backgroundColor: 'var(--color-surface-muted)',
                border: '1px solid var(--color-border)',
                fontSize: '0.75rem',
                fontWeight: 600,
                color: 'var(--color-action)',
                marginBottom: '16px',
                textTransform: 'uppercase',
                letterSpacing: '0.04em',
              }}
            >
              <Shield size={13} />
              Technical URL Inspection Engine
            </div>

            <h1
              style={{
                fontSize: 'clamp(1.75rem, 4vw, 2.25rem)',
                fontWeight: 700,
                letterSpacing: '-0.025em',
                marginBottom: '14px',
                color: 'var(--color-text-primary)',
              }}
            >
              Deep URL Analysis & Risk Inspection
            </h1>

            <p
              style={{
                fontSize: '1rem',
                color: 'var(--color-text-secondary)',
                lineHeight: 1.6,
                marginBottom: '32px',
                maxWidth: '640px',
                marginLeft: 'auto',
                marginRight: 'auto',
              }}
            >
              LinkGuard analyzes destination URLs, follows and verifies HTTP redirect chains, audits browser security headers, and flags suspicious indicators through strict rule-based heuristics.
            </p>

            {/* Central URL Inspection Form */}
            <form onSubmit={handleSubmit} noValidate style={{ width: '100%', maxWidth: '640px', margin: '0 auto' }}>
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '8px',
                  }}
                  className="scanner-input-group"
                >
                  <div style={{ position: 'relative', width: '100%' }}>
                    <input
                      type="text"
                      value={url}
                      onChange={(e) => {
                        setUrl(e.target.value);
                        if (error) setError('');
                        if (rejectedReport) setRejectedReport(null);
                      }}
                      placeholder="https://example.com/login"
                      aria-label="URL to inspect"
                      className="form-input"
                      disabled={isScanning}
                      style={{
                        paddingLeft: '38px',
                        fontSize: '0.9375rem',
                        fontFamily: 'var(--font-mono)',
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

                  <button
                    type="submit"
                    disabled={isScanning}
                    className="btn btn-primary"
                    style={{
                      minHeight: '44px',
                      padding: '10px 20px',
                      fontWeight: 600,
                    }}
                  >
                    {isScanning ? 'Inspecting Target...' : (
                      <>
                        <span>Inspect URL</span>
                        <ArrowRight size={16} />
                      </>
                    )}
                  </button>
                </div>

                {!isAuthenticated && (
                  <p style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', textAlign: 'left', marginTop: '4px' }}>
                    Note: An authenticated account is required to execute SSRF-protected scans and access persistent reports.
                  </p>
                )}
              </div>

              {error && (
                <div style={{ marginTop: '12px', textAlign: 'left' }}>
                  <ErrorMessage message={error} onDismiss={() => setError('')} />
                </div>
              )}
              {rejectedReport && (
                <div style={{ textAlign: 'left' }}>
                  <RejectedInputCard report={rejectedReport} />
                </div>
              )}
            </form>
          </div>
        </section>

        {/* Technical Capabilities Section */}
        <section style={{ padding: '48px 16px' }}>
          <div className="container">
            <div style={{ textAlign: 'center', marginBottom: '32px' }}>
              <h2 style={{ fontSize: '1.25rem', marginBottom: '8px' }}>
                Inspection Pipeline
              </h2>
              <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)', maxWidth: '520px', margin: '0 auto' }}>
                Deterministic, rule-based verification designed for developers and security analysts.
              </p>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                gap: '16px',
              }}
            >
              <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div style={{ color: 'var(--color-action)' }}>
                  <Terminal size={22} />
                </div>
                <h3 style={{ fontSize: '0.9375rem' }}>SSRF & Destination Defense</h3>
                <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                  Prevents requests to private, loopback, link-local, and reserved IP ranges via DNS resolution checks and socket-level IP pinning.
                </p>
              </div>

              <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div style={{ color: 'var(--color-action)' }}>
                  <ArrowRight size={22} />
                </div>
                <h3 style={{ fontSize: '0.9375rem' }}>Redirect Chain Tracing</h3>
                <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                  Monitors intermediate redirect status codes (301, 302, 307, 308), flags cross-host redirects, and limits traversal hops.
                </p>
              </div>

              <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div style={{ color: 'var(--color-action)' }}>
                  <Lock size={22} />
                </div>
                <h3 style={{ fontSize: '0.9375rem' }}>Security Headers Audit</h3>
                <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                  Verifies browser defense headers including Strict-Transport-Security, Content-Security-Policy, and frame options.
                </p>
              </div>

              <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div style={{ color: 'var(--color-action)' }}>
                  <AlertTriangle size={22} />
                </div>
                <h3 style={{ fontSize: '0.9375rem' }}>Rule-Based Risk Heuristics</h3>
                <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                  Synthesizes protocol signals, hostname anomalies (punycode, IP literals), and credential leaks into an honest risk summary.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Limitations Notice */}
        <section style={{ padding: '0 16px 48px' }}>
          <div className="container" style={{ maxWidth: '780px' }}>
            <div
              className="card-muted"
              style={{
                padding: '16px 20px',
                borderLeft: '3px solid var(--color-action)',
              }}
            >
              <h4 style={{ fontSize: '0.8125rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--color-text-secondary)', marginBottom: '4px' }}>
                Scope & Limitations
              </h4>
              <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                LinkGuard relies on passive HTTP inspection and four-dimensional heuristic analysis (Threat Risk, Security Posture, Inspection Confidence, and SSRF/Input Policy). It does not execute client JavaScript, download malicious binaries, or consult external threat reputation providers. A LOW threat risk rating is never a guarantee of destination safety.
              </p>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer
        style={{
          borderTop: '1px solid var(--color-border)',
          backgroundColor: 'var(--color-surface)',
          padding: '24px 16px',
          textAlign: 'center',
          fontSize: '0.8125rem',
          color: 'var(--color-text-muted)',
        }}
      >
        <div className="container" style={{ display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'center' }}>
          <div>LinkGuard &mdash; Technical Security URL Analysis</div>
          <div style={{ display: 'flex', gap: '16px' }}>
            <Link to="/login" style={{ color: 'var(--color-text-secondary)' }}>Log In</Link>
            <Link to="/register" style={{ color: 'var(--color-text-secondary)' }}>Create Account</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
