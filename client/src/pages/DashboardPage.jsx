import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Search, ArrowRight, ShieldCheck, AlertTriangle, AlertCircle, ShieldAlert, History, Lock } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';
import { scanApi } from '../api/scanApi.js';
import DimensionBadge from '../components/DimensionBadge.jsx';
import RejectedInputCard from '../components/RejectedInputCard.jsx';
import LoadingState from '../components/LoadingState.jsx';
import EmptyState from '../components/EmptyState.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import { formatRelativeTime } from '../utils/formatters.js';

export default function DashboardPage() {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [scanUrl, setScanUrl] = useState('');
  const [urlError, setUrlError] = useState('');
  const [rejectedReport, setRejectedReport] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  const [scans, setScans] = useState([]);
  const [stats, setStats] = useState(null);
  const [isLoadingHistory, setIsLoadingHistory] = useState(true);
  const [historyError, setHistoryError] = useState('');

  const fetchDashboardData = async () => {
    setIsLoadingHistory(true);
    setHistoryError('');
    try {
      const data = await scanApi.getScans({ page: 1, limit: 100 });
      const scanList = data.scans || [];
      setScans(scanList.slice(0, 5));

      const total = data.pagination?.total || scanList.length;
      let low = 0;
      let medium = 0;
      let highOrCritical = 0;
      let weakPosture = 0;
      let blockedSsrf = 0;

      scanList.forEach((s) => {
        const threat = (s.assessment?.threatRisk || '').toUpperCase();
        if (threat === 'LOW') low++;
        else if (threat === 'MEDIUM') medium++;
        else if (threat === 'HIGH' || threat === 'CRITICAL') highOrCritical++;

        if ((s.assessment?.securityPosture || '').toUpperCase() === 'WEAK') weakPosture++;
        if ((s.assessment?.policyStatus || '').toUpperCase() === 'BLOCKED_SSRF') blockedSsrf++;
      });

      setStats({
        total,
        low,
        medium,
        highOrCritical,
        weakPosture,
        blockedSsrf,
      });
    } catch (err) {
      setHistoryError(err.message || 'Failed to retrieve scan history.');
    } finally {
      setIsLoadingHistory(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const handleScanSubmit = async (e) => {
    e.preventDefault();
    setUrlError('');
    setRejectedReport(null);

    const trimmed = scanUrl.trim();
    if (!trimmed) {
      setUrlError('Please enter a URL to inspect.');
      return;
    }

    setIsScanning(true);
    try {
      const report = await scanApi.checkUrl(trimmed);
      if (report?.id) {
        navigate(`/scans/${report.id}`);
      } else {
        throw new Error('Report generated without an ID.');
      }
    } catch (err) {
      if (err.data?.assessment?.policyStatus === 'REJECTED_INPUT') {
        setRejectedReport(err.data);
      } else {
        setUrlError(err.message || 'Inspection failed. Please verify the URL.');
      }
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Header Greeting */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
        <h1 style={{ fontSize: '1.375rem', fontWeight: 600 }}>
          Security Overview
        </h1>
        <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Signed in as <span className="mono" style={{ fontWeight: 600, color: 'var(--color-text-primary)' }}>{user?.email}</span>
        </p>
      </div>

      {/* Prominent URL Scanner Card */}
      <div className="card" style={{ padding: '20px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '6px' }}>
          Inspect Target URL
        </h2>
        <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', marginBottom: '16px' }}>
          Execute SSRF-protected DNS resolution, per-hop redirect classification, and four-dimensional risk evaluation (reputation not checked).
        </p>

        <form onSubmit={handleScanSubmit} noValidate>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }} className="scanner-input-group">
              <div style={{ position: 'relative', width: '100%' }}>
                <input
                  type="text"
                  value={scanUrl}
                  onChange={(e) => {
                    setScanUrl(e.target.value);
                    if (urlError) setUrlError('');
                    if (rejectedReport) setRejectedReport(null);
                  }}
                  placeholder="https://example.com/login"
                  aria-label="URL to inspect"
                  className="form-input"
                  disabled={isScanning}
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

              <button
                type="submit"
                disabled={isScanning}
                className="btn btn-primary"
                style={{ minHeight: '44px', padding: '10px 20px', fontWeight: 600 }}
              >
                {isScanning ? 'Analyzing...' : (
                  <>
                    <span>Inspect Target</span>
                    <ArrowRight size={16} />
                  </>
                )}
              </button>
            </div>

            {urlError && <ErrorMessage message={urlError} onDismiss={() => setUrlError('')} />}
            {rejectedReport && <RejectedInputCard report={rejectedReport} />}
          </div>
        </form>
      </div>

      {/* V2 Statistics from History */}
      <div>
        <h2 style={{ fontSize: '0.9375rem', fontWeight: 600, color: 'var(--color-text-secondary)', marginBottom: '12px', textTransform: 'uppercase', letterSpacing: '0.03em' }}>
          Risk Classification V2 Metrics
        </h2>

        {isLoadingHistory ? (
          <div className="card" style={{ padding: '24px' }}>
            <LoadingState message="Loading scan metrics..." minHeight="80px" />
          </div>
        ) : historyError ? (
          <ErrorMessage message={historyError} onRetry={fetchDashboardData} />
        ) : (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
              gap: '12px',
            }}
          >
            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', textTransform: 'uppercase', fontWeight: 600 }}>
                Total Scans
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-text-primary)' }}>
                {stats?.total ?? 0}
              </div>
            </div>

            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-risk-low)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                <ShieldCheck size={14} /> Low Threat
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-risk-low)' }}>
                {stats?.low ?? 0}
              </div>
            </div>

            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-risk-medium)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                <AlertTriangle size={14} /> Medium Threat
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-risk-medium)' }}>
                {stats?.medium ?? 0}
              </div>
            </div>

            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-risk-high)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                <AlertCircle size={14} /> High / Critical
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-risk-high)' }}>
                {stats?.highOrCritical ?? 0}
              </div>
            </div>

            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-risk-high)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                <Lock size={14} /> Weak Posture
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-risk-high)' }}>
                {stats?.weakPosture ?? 0}
              </div>
            </div>

            <div className="card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-risk-medium)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                <ShieldAlert size={14} /> Blocked SSRF
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, marginTop: '4px', color: 'var(--color-risk-medium)' }}>
                {stats?.blockedSsrf ?? 0}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Recent Scans Section */}
      <div>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
          <h2 style={{ fontSize: '0.9375rem', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase', letterSpacing: '0.03em' }}>
            Recent Activity
          </h2>
          {scans.length > 0 && (
            <Link to="/history" style={{ fontSize: '0.8125rem', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
              <span>View full history</span>
              <ArrowRight size={14} />
            </Link>
          )}
        </div>

        {isLoadingHistory ? (
          <div className="card" style={{ padding: '32px' }}>
            <LoadingState message="Retrieving recent activity..." minHeight="120px" />
          </div>
        ) : scans.length === 0 ? (
          <EmptyState
            title="No scan history available"
            description="You have not inspected any URLs yet. Enter a destination URL in the box above to generate your first four-dimensional assessment."
            icon={History}
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {scans.map((scan) => (
              <div
                key={scan.id}
                className="card"
                style={{
                  padding: '14px 16px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', flex: 1, minWidth: '240px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                    <DimensionBadge dimension="threatRisk" value={scan.assessment?.threatRisk} showPrefix />
                    <DimensionBadge dimension="securityPosture" value={scan.assessment?.securityPosture} showPrefix />
                    <DimensionBadge dimension="inspectionConfidence" value={scan.assessment?.inspectionConfidence} showPrefix />
                    <DimensionBadge dimension="policyStatus" value={scan.assessment?.policyStatus} showPrefix />
                    <span style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                      {formatRelativeTime(scan.createdAt)}
                    </span>
                  </div>
                  <div
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.8125rem',
                      color: 'var(--color-text-primary)',
                      wordBreak: 'break-all',
                      overflowWrap: 'anywhere',
                    }}
                  >
                    {scan.url}
                  </div>
                </div>

                <Link
                  to={`/scans/${scan.id}`}
                  className="btn btn-secondary"
                  style={{
                    padding: '6px 12px',
                    minHeight: '36px',
                    fontSize: '0.8125rem',
                    flexShrink: 0,
                  }}
                >
                  <span>View Report</span>
                  <ArrowRight size={14} />
                </Link>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
