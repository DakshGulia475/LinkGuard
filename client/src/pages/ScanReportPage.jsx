import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { ArrowLeft, Trash2, Calendar, Globe, Server, Shield, FileText, AlertCircle, Info, RefreshCw } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import RiskBadge from '../components/RiskBadge.jsx';
import StatusBadge from '../components/StatusBadge.jsx';
import UrlDisplay from '../components/UrlDisplay.jsx';
import RedirectChain from '../components/RedirectChain.jsx';
import SecurityHeaders from '../components/SecurityHeaders.jsx';
import SignalsList from '../components/SignalsList.jsx';
import Modal from '../components/Modal.jsx';
import LoadingState from '../components/LoadingState.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import { formatDate, formatBytes, getHttpStatusText } from '../utils/formatters.js';

export default function ScanReportPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  // Delete modal state
  const [isDeleteModalOpen, setIsDeleteModalOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const fetchScan = async () => {
    setIsLoading(true);
    setError('');
    try {
      const data = await scanApi.getScanById(id);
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

  const { assessment = {}, inspection = {}, signals = {}, reputation = {}, limitations = [], createdAt } = scan;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Top Navigation & Actions */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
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

      {/* Primary Assessment Summary Card */}
      <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
            <RiskBadge riskLevel={assessment.riskLevel} size="lg" />
            <StatusBadge status={assessment.status} />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
            <Calendar size={14} />
            <span>{formatDate(createdAt)}</span>
          </div>
        </div>

        <div>
          <h2 style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--color-text-primary)', marginBottom: '8px' }}>
            Executive Assessment
          </h2>
          <p style={{ fontSize: '0.9375rem', color: 'var(--color-text-primary)', lineHeight: 1.5 }}>
            {assessment.summary}
          </p>
        </div>

        {assessment.reasons && assessment.reasons.length > 0 && (
          <div style={{ borderTop: '1px solid var(--color-border-subtle)', paddingTop: '12px' }}>
            <h3 style={{ fontSize: '0.8125rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: '8px', letterSpacing: '0.03em' }}>
              Contributing Findings
            </h3>
            <ul style={{ paddingLeft: '20px', display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>
              {assessment.reasons.map((reason, idx) => (
                <li key={idx}>{reason}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Target & Technical Inspection Details */}
      <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600 }}>
          Target URLs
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

        {/* Technical HTTP Metadata Grid */}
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
            <div style={{ fontSize: '0.9375rem', fontWeight: 600, marginTop: '2px' }}>
              {formatBytes(inspection.responseBytes)}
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
        </div>
      </div>

      {/* Redirect Chain Inspection */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Redirect Chain Verification
        </h2>
        <RedirectChain
          redirectCount={inspection.redirectCount}
          redirectChain={inspection.redirectChain}
        />
      </div>

      {/* Security Headers Audit */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Browser Security Headers
        </h2>
        <SecurityHeaders securityHeaders={inspection.securityHeaders} />
      </div>

      {/* Detailed Technical Signals */}
      <div className="card" style={{ padding: '24px' }}>
        <h2 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '14px' }}>
          Technical Risk Signals
        </h2>
        <SignalsList signals={signals} />
      </div>

      {/* Reputation Provider Status */}
      <div className="card" style={{ padding: '20px' }}>
        <h2 style={{ fontSize: '0.9375rem', fontWeight: 600, marginBottom: '10px' }}>
          External Reputation Check
        </h2>
        <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <div>
            Status:{' '}
            <span className="mono" style={{ fontWeight: 600, color: 'var(--color-text-primary)' }}>
              {reputation.status === 'not_checked' ? 'Not Checked (Passive Mode)' : reputation.status}
            </span>
          </div>
          <div>
            Provider:{' '}
            <span className="mono">
              {reputation.provider || 'None configured'}
            </span>
          </div>
        </div>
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
