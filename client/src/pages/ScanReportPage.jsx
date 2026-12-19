import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { ArrowLeft, Trash2, Calendar, ShieldAlert, Lock, Activity, ShieldCheck } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import DimensionBadge from '../components/DimensionBadge.jsx';
import UrlDisplay from '../components/UrlDisplay.jsx';
import RedirectChain from '../components/RedirectChain.jsx';
import SecurityHeaders from '../components/SecurityHeaders.jsx';
import SignalsList from '../components/SignalsList.jsx';
import Modal from '../components/Modal.jsx';
import LoadingState from '../components/LoadingState.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import {
  formatDate,
  formatBytes,
  getHttpStatusText,
  getThreatRiskMeta,
  getSecurityPostureMeta,
  getReputationMeta,
  formatBodyStatus,
  isValidV2ScanReport,
} from '../utils/formatters.js';

function isValidV2Report(scan) {
  const a = scan?.assessment;
  return Boolean(
    scan &&
    scan.schemaVersion === 2 &&
    a &&
    a.threatRisk &&
    a.securityPosture &&
    a.inspectionConfidence &&
    a.policyStatus &&
    typeof a.threatScore === 'number'
  );
}

function TelemetryPill({ label, value }) {
  let color = 'var(--color-text-secondary)';
  let bg = 'var(--color-surface-muted)';
  let border = 'var(--color-border)';

  if (value === true) {
    color = 'var(--color-risk-low)';
    bg = 'var(--color-risk-low-bg)';
    border = 'var(--color-risk-low-border)';
  } else if (value === false) {
    color = 'var(--color-risk-high)';
    bg = 'var(--color-risk-high-bg)';
    border = 'var(--color-risk-high-border)';
  }

  const displayValue =
    value === true ? 'Yes' : value === false ? 'No' : value === null ? 'N/A' : String(value);

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '8px',
        padding: '6px 10px',
        borderRadius: 'var(--radius-sm)',
        backgroundColor: bg,
        border: `1px solid ${border}`,
        fontSize: '0.75rem',
      }}
    >
      <span style={{ color: 'var(--color-text-secondary)' }}>{label}</span>
      <span className="mono" style={{ fontWeight: 600, color }}>
        {displayValue}
      </span>
    </div>
  );
}

export default function ScanReportPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  const [isDeleteModalOpen, setIsDeleteModalOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const fetchScan = async () => {
    setIsLoading(true);
    setError('');
    try {
      const data = await scanApi.getScanById(id);
      if (!isValidV2ScanReport(data)) {
        setError('This scan record does not satisfy the Risk Classification V2 schema. Legacy V1 scans are retired.');
        setScan(null);
        return;
      }
      setScan(data);
    } catch (err) {
      setError(err.message || 'Failed to load scan report.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    if (id) {
      fetchScan();
    }
  }, [id]);

  const handleDelete = async () => {
    setIsDeleting(true);
    setDeleteError('');
    try {
      await scanApi.deleteScan(id);
      setIsDeleteModalOpen(false);
      navigate('/history', { replace: true });
    } catch (err) {
      setDeleteError(err.message || 'Failed to delete scan report.');
    } finally {
      setIsDeleting(false);
    }
  };

  if (isLoading) {
    return (
      <div className="card" style={{ padding: '40px' }}>
        <LoadingState message="Fetching technical inspection report..." minHeight="240px" />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <ErrorMessage message={error || 'Scan report could not be found.'} onRetry={fetchScan} />
        <div>
          <Link to="/history" className="btn btn-secondary">
            <ArrowLeft size={16} />
            <span>Back to History</span>
          </Link>
        </div>
      </div>
    );
  }

  const {
    assessment,
    inspection = {},
    signals = {},
    reputation = {},
    limitations = [],
    createdAt,
  } = scan;

  const threatMeta = getThreatRiskMeta(assessment.threatRisk);
  const postureMeta = getSecurityPostureMeta(assessment.securityPosture);
  const reputationMeta = getReputationMeta(reputation.status);
  const telemetry = inspection.telemetry || null;
  const domainAge = inspection.domainAge || null;
  const htmlAnalysis = inspection.htmlAnalysis || null;
  const scoreBreakdown = Array.isArray(assessment.threatScoreBreakdown)
    ? assessment.threatScoreBreakdown
    : [];
  const postureDeductions = Array.isArray(assessment.securityPostureDeductions)
    ? assessment.securityPostureDeductions
    : [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Top Navigation & Actions */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <button
            type="button"
            onClick={() => navigate(-1)}
            className="btn btn-subtle"
            style={{ padding: '6px 10px', minHeight: '36px', fontSize: '0.8125rem' }}
          >
            <ArrowLeft size={16} />
            <span>Back</span>
          </button>
          <span style={{ fontSize: '0.8125rem', color: 'var(--color-text-muted)' }}>|</span>
          <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
            ID: {scan.id}
          </span>
          <span style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <Calendar size={13} />
            {formatDate(createdAt)}
          </span>
        </div>

        <button
          type="button"
          onClick={() => setIsDeleteModalOpen(true)}
          className="btn btn-danger"
          style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
        >
          <Trash2 size={14} />
          <span>Delete Report</span>
        </button>
      </div>

      {/* Executive Summary Banner */}
      <div className="card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
          <h1 style={{ fontSize: '1.125rem', fontWeight: 600 }}>
            Four-Dimensional Risk Assessment
          </h1>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            <DimensionBadge dimension="threatRisk" value={assessment.threatRisk} showPrefix />
            <DimensionBadge dimension="securityPosture" value={assessment.securityPosture} showPrefix />
            <DimensionBadge dimension="inspectionConfidence" value={assessment.inspectionConfidence} showPrefix />
            <DimensionBadge dimension="policyStatus" value={assessment.policyStatus} showPrefix />
          </div>
        </div>
        <p style={{ fontSize: '0.9375rem', color: 'var(--color-text-primary)', lineHeight: 1.5 }}>
          {assessment.summary}
        </p>
      </div>

      {/* Four Independent Dimension Cards */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '16px',
        }}
      >
        {/* 1. Threat Risk */}
        <div className="card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <ShieldAlert size={18} style={{ color: 'var(--color-action)' }} />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 600 }}>1. Threat Risk</h2>
            </div>
            <DimensionBadge dimension="threatRisk" value={assessment.threatRisk} />
          </div>

          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: '8px' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>Threat Score</span>
            <span className="mono" style={{ fontSize: '1.125rem', fontWeight: 700, color: 'var(--color-text-primary)' }}>
              {assessment.threatScore} / 100
            </span>
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.45 }}>
            {threatMeta.description}
          </p>

          {assessment.redirectCapApplied && (
            <div className="card-muted" style={{ padding: '8px 10px', fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>
              Redirect score capped at {assessment.redirectScoreCapped}/40 (raw redirect points: {assessment.redirectScoreRaw}).
            </div>
          )}

          {scoreBreakdown.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '10px' }}>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
                Contributing Score Signals
              </div>
              {scoreBreakdown.map((item, idx) => (
                <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', fontSize: '0.8125rem' }}>
                  <span style={{ color: 'var(--color-text-primary)' }}>
                    <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginRight: '6px' }}>
                      {item.signalId}
                    </span>
                  </span>
                  <span className="mono" style={{ fontWeight: 600, color: 'var(--color-risk-high)', flexShrink: 0 }}>
                    +{item.points}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '10px' }}>
              No threat-scoring signals triggered. Note: LOW threat risk is not a guarantee of safety.
            </div>
          )}
        </div>

        {/* 2. Website Security Posture */}
        <div className="card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Lock size={18} style={{ color: 'var(--color-action)' }} />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 600 }}>2. Website Security Posture</h2>
            </div>
            <DimensionBadge dimension="securityPosture" value={assessment.securityPosture} />
          </div>

          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: '8px' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>Posture Score</span>
            <span className="mono" style={{ fontSize: '1.125rem', fontWeight: 700, color: 'var(--color-text-primary)' }}>
              {typeof assessment.securityPostureScore === 'number'
                ? `${assessment.securityPostureScore} / 100`
                : 'N/A'}
            </span>
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.45 }}>
            {assessment.postureReason || postureMeta.description}
          </p>

          {postureDeductions.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '10px' }}>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
                Header Deductions
              </div>
              {postureDeductions.map((ded, idx) => (
                <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', fontSize: '0.8125rem' }}>
                  <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--color-text-primary)' }}>{ded.header}</span>
                  <span className="mono" style={{ fontWeight: 600, color: 'var(--color-risk-high)' }}>{ded.points}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 3. Inspection Confidence */}
        <div className="card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Activity size={18} style={{ color: 'var(--color-action)' }} />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 600 }}>3. Inspection Confidence</h2>
            </div>
            <DimensionBadge dimension="inspectionConfidence" value={assessment.inspectionConfidence} />
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.45 }}>
            {assessment.confidenceReason || 'Confidence reflects how much network and HTTP metadata evidence was successfully observed.'}
          </p>

          {telemetry ? (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '6px', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '10px' }}>
              <TelemetryPill label="DNS Resolved" value={telemetry.dnsResolved} />
              <TelemetryPill label="TCP Connected" value={telemetry.tcpConnected} />
              <TelemetryPill label="TLS Verified" value={telemetry.tlsVerified} />
              <TelemetryPill label="HTTP Response" value={telemetry.httpResponseReceived} />
              <TelemetryPill label="Final Reached" value={telemetry.finalDestinationReached} />
              <TelemetryPill label="Metadata Inspected" value={telemetry.responseMetadataInspected} />
            </div>
          ) : (
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '10px' }}>
              Aggregate telemetry not recorded for this inspection.
            </div>
          )}
        </div>

        {/* 4. SSRF / Input Policy */}
        <div className="card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <ShieldCheck size={18} style={{ color: 'var(--color-action)' }} />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 600 }}>4. SSRF / Input Policy</h2>
            </div>
            <DimensionBadge dimension="policyStatus" value={assessment.policyStatus} />
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.45 }}>
            {assessment.policyExplanation || 'Indicates whether the URL satisfied input validation and SSRF destination protections.'}
          </p>

          <div
            className="card-muted"
            style={{
              marginTop: 'auto',
              padding: '10px 12px',
              fontSize: '0.75rem',
              color: 'var(--color-text-secondary)',
              backgroundColor: reputationMeta.bg,
              border: `1px solid ${reputationMeta.border}`,
              borderRadius: 'var(--radius-sm)',
              display: 'flex',
              flexDirection: 'column',
              gap: '4px',
            }}
          >
            <div>
              <strong>External Threat Reputation:</strong>{' '}
              <span className="mono" style={{ color: reputationMeta.color, fontWeight: 600 }}>
                {reputationMeta.label}
              </span>
              {reputation.provider && (
                <span className="mono" style={{ marginLeft: '6px', color: 'var(--color-text-muted)' }}>
                  ({reputation.provider})
                </span>
              )}
            </div>
            <div>{reputationMeta.description}</div>
            {Array.isArray(reputation.checkedProviders) && reputation.checkedProviders.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '4px' }}>
                {reputation.checkedProviders.map((cp, idx) => (
                  <span key={idx} className="code-box" style={{ padding: '2px 6px', fontSize: '0.6875rem' }}>
                    {cp.provider}: {cp.status}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Target & Technical Inspection Details */}
      <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600 }}>
          Target URLs & Response Metadata
        </h2>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div>
            <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-secondary)', marginBottom: '4px', textTransform: 'uppercase' }}>
              Original Requested URL
            </div>
            <UrlDisplay url={inspection.originalUrl || scan.url} showExternal={true} />
          </div>

          <div>
            <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-secondary)', marginBottom: '4px', textTransform: 'uppercase' }}>
              Final Destination URL
            </div>
            <UrlDisplay url={inspection.finalUrl || scan.url} showExternal={true} />
          </div>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: '12px',
            marginTop: '8px',
          }}
        >
          <div className="card-muted">
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase' }}>
              HTTP Status
            </div>
            <div style={{ fontSize: '0.9375rem', fontWeight: 600, marginTop: '2px', fontFamily: 'var(--font-mono)' }}>
              {inspection.httpStatus ? `${inspection.httpStatus} (${getHttpStatusText(inspection.httpStatus)})` : 'No Response'}
            </div>
          </div>

          <div className="card-muted">
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase' }}>
              Content-Type
            </div>
            <div style={{ fontSize: '0.8125rem', marginTop: '2px', fontFamily: 'var(--font-mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={inspection.contentType || 'Not declared'}>
              {inspection.contentType || 'Not declared'}
            </div>
          </div>

          <div className="card-muted">
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase' }}>
              Response Payload
            </div>
            <div style={{ fontSize: '0.8125rem', fontWeight: 600, marginTop: '2px' }}>
              {formatBytes(inspection.responseBytes)}
            </div>
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', marginTop: '2px' }}>
              {formatBodyStatus(inspection.responseBodyStatus)}
            </div>
          </div>

          <div className="card-muted">
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase' }}>
              Redirect Hops
            </div>
            <div style={{ fontSize: '0.9375rem', fontWeight: 600, marginTop: '2px' }}>
              {inspection.redirectCount ?? 0}
            </div>
          </div>

          <div className="card-muted">
            <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase' }}>
              Domain Age (RDAP)
            </div>
            <div style={{ fontSize: '0.8125rem', fontWeight: 600, marginTop: '2px' }}>
              {domainAge?.status === 'available' && typeof domainAge.ageDays === 'number'
                ? `${domainAge.ageDays} day(s)`
                : domainAge?.status
                  ? domainAge.status.replace(/_/g, ' ')
                  : 'Not recorded'}
            </div>
            {domainAge?.registrationDate && (
              <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', marginTop: '2px' }}>
                Registered: {formatDate(domainAge.registrationDate)}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Static HTML Inspection Findings (when inspected) */}
      {htmlAnalysis?.inspected && (
        <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <h2 style={{ fontSize: '1rem', fontWeight: 600 }}>
            Static HTML Inspection (No Script Execution)
          </h2>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' }}>
            <TelemetryPill label="Password Fields" value={htmlAnalysis.passwordFieldCount} />
            <TelemetryPill label="HTML Forms" value={htmlAnalysis.formCount} />
            <TelemetryPill label="Cross-Origin Form" value={htmlAnalysis.hasCrossOriginForm} />
            <TelemetryPill label="Insecure Form Action" value={htmlAnalysis.hasInsecureFormAction} />
            <TelemetryPill label="External Meta Refresh" value={htmlAnalysis.hasExternalMetaRefresh} />
            <TelemetryPill label="Hidden/Obfuscated" value={Boolean(htmlAnalysis.hasHiddenIframe || htmlAnalysis.hasObfuscatedScript)} />
          </div>
        </div>
      )}

      {/* Per-Hop Redirect Telemetry & Transition Classifications */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Redirect Chain & Per-Hop Telemetry
        </h2>
        <RedirectChain
          redirectCount={inspection.redirectCount}
          hopTelemetry={inspection.hopTelemetry}
          redirectTransitions={inspection.redirectTransitions}
        />
      </div>

      {/* Security Headers Audit */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Browser Security Headers
        </h2>
        <SecurityHeaders
          securityHeaders={inspection.securityHeaders}
          securityPosture={assessment.securityPosture}
          securityPostureScore={assessment.securityPostureScore}
          securityPostureDeductions={postureDeductions}
        />
      </div>

      {/* Detailed Technical Signals */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Technical Signals & Plain-Language Explanations
        </h2>
        <SignalsList signals={signals} />
      </div>

      {/* Transparent Limitations Box */}
      <div
        className="card-muted"
        style={{
          padding: '20px',
          borderLeft: '3px solid var(--color-action)',
        }}
      >
        <h3 style={{ fontSize: '0.8125rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: '8px', letterSpacing: '0.04em' }}>
          Scope & Inspection Limitations
        </h3>
        <ul style={{ paddingLeft: '20px', display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
          {limitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </div>

      {/* Delete Confirmation Modal */}
      <Modal
        isOpen={isDeleteModalOpen}
        onClose={() => !isDeleting && setIsDeleteModalOpen(false)}
        title="Confirm Report Deletion"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <p style={{ fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>
            Are you sure you want to permanently delete this scan report? This action cannot be undone.
          </p>

          <div className="code-box" style={{ fontSize: '0.75rem' }}>
            {scan.url}
          </div>

          {deleteError && <ErrorMessage message={deleteError} />}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '8px' }}>
            <button
              type="button"
              disabled={isDeleting}
              onClick={() => setIsDeleteModalOpen(false)}
              className="btn btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={isDeleting}
              onClick={handleDelete}
              className="btn btn-danger"
            >
              {isDeleting ? 'Deleting...' : 'Delete Permanently'}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
