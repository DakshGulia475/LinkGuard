import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { Search, Trash2, ArrowRight, ChevronLeft, ChevronRight } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import DimensionBadge from '../components/DimensionBadge.jsx';
import Modal from '../components/Modal.jsx';
import LoadingState from '../components/LoadingState.jsx';
import EmptyState from '../components/EmptyState.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import { formatDate } from '../utils/formatters.js';

const THREAT_RISK_OPTIONS = [
  { value: '', label: 'All Threat Levels' },
  { value: 'LOW', label: 'Threat: LOW' },
  { value: 'MEDIUM', label: 'Threat: MEDIUM' },
  { value: 'HIGH', label: 'Threat: HIGH' },
  { value: 'CRITICAL', label: 'Threat: CRITICAL' },
  { value: 'UNKNOWN', label: 'Threat: UNKNOWN' },
];

const POSTURE_OPTIONS = [
  { value: '', label: 'All Postures' },
  { value: 'STRONG', label: 'Posture: STRONG' },
  { value: 'MODERATE', label: 'Posture: MODERATE' },
  { value: 'WEAK', label: 'Posture: WEAK' },
  { value: 'NOT_APPLICABLE', label: 'Posture: N/A' },
  { value: 'UNKNOWN', label: 'Posture: UNKNOWN' },
];

const CONFIDENCE_OPTIONS = [
  { value: '', label: 'All Confidences' },
  { value: 'HIGH', label: 'Confidence: HIGH' },
  { value: 'LIMITED', label: 'Confidence: LIMITED' },
  { value: 'NONE', label: 'Confidence: NONE' },
];

const POLICY_OPTIONS = [
  { value: '', label: 'All Policies' },
  { value: 'ALLOWED', label: 'Policy: ALLOWED' },
  { value: 'BLOCKED_SSRF', label: 'Policy: BLOCKED_SSRF' },
  { value: 'REJECTED_INPUT', label: 'Policy: REJECTED_INPUT' },
];

export default function ScanHistoryPage() {
  const [scans, setScans] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 10,
    total: 0,
    totalPages: 1,
    hasNextPage: false,
    hasPrevPage: false,
  });

  const [page, setPage] = useState(1);
  const [threatRisk, setThreatRisk] = useState('');
  const [securityPosture, setSecurityPosture] = useState('');
  const [inspectionConfidence, setInspectionConfidence] = useState('');
  const [policyStatus, setPolicyStatus] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  const [targetScanToDelete, setTargetScanToDelete] = useState(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const fetchScans = useCallback(async () => {
    setIsLoading(true);
    setError('');
    try {
      const data = await scanApi.getScans({
        page,
        limit: 10,
        threatRisk: threatRisk || undefined,
        securityPosture: securityPosture || undefined,
        inspectionConfidence: inspectionConfidence || undefined,
        policyStatus: policyStatus || undefined,
        search: searchQuery || undefined,
      });

      setScans(data.scans || []);
      if (data.pagination) {
        setPagination(data.pagination);
      }
    } catch (err) {
      setError(err.message || 'Failed to retrieve scan history.');
    } finally {
      setIsLoading(false);
    }
  }, [page, threatRisk, securityPosture, inspectionConfidence, policyStatus, searchQuery]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setSearchQuery(searchInput.trim());
  };

  const handleDeleteConfirm = async () => {
    if (!targetScanToDelete) return;
    setIsDeleting(true);
    setDeleteError('');
    try {
      await scanApi.deleteScan(targetScanToDelete.id);
      setTargetScanToDelete(null);
      fetchScans();
    } catch (err) {
      setDeleteError(err.message || 'Failed to delete scan record.');
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h1 style={{ fontSize: '1.375rem', fontWeight: 600, marginBottom: '6px' }}>
          Scan History
        </h1>
        <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Historical records of URL security inspections across Threat Risk, Security Posture, Confidence, and SSRF Policy.
        </p>
      </div>

      {/* Filter and Search Bar */}
      <div className="card" style={{ padding: '16px' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }} className="history-controls">
          <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
            <form onSubmit={handleSearchSubmit} style={{ flex: 1, minWidth: '220px', display: 'flex', gap: '6px' }}>
              <div style={{ position: 'relative', width: '100%' }}>
                <input
                  type="text"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search domain or URL substring..."
                  className="form-input"
                  style={{ paddingLeft: '36px', fontSize: '0.875rem', minHeight: '40px' }}
                />
                <Search
                  size={16}
                  style={{
                    position: 'absolute',
                    left: '12px',
                    top: '50%',
                    transform: 'translateY(-50%)',
                    color: 'var(--color-text-muted)',
                  }}
                />
              </div>
              <button
                type="submit"
                className="btn btn-secondary"
                style={{ padding: '8px 14px', minHeight: '40px', fontSize: '0.8125rem' }}
              >
                Search
              </button>
            </form>

            <div style={{ minWidth: '165px' }}>
              <select
                value={threatRisk}
                onChange={(e) => { setThreatRisk(e.target.value); setPage(1); }}
                className="form-select"
                style={{ minHeight: '40px', fontSize: '0.875rem' }}
                aria-label="Filter by threat risk"
              >
                {THREAT_RISK_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>

            <div style={{ minWidth: '165px' }}>
              <select
                value={securityPosture}
                onChange={(e) => { setSecurityPosture(e.target.value); setPage(1); }}
                className="form-select"
                style={{ minHeight: '40px', fontSize: '0.875rem' }}
                aria-label="Filter by security posture"
              >
                {POSTURE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>

            <div style={{ minWidth: '165px' }}>
              <select
                value={inspectionConfidence}
                onChange={(e) => { setInspectionConfidence(e.target.value); setPage(1); }}
                className="form-select"
                style={{ minHeight: '40px', fontSize: '0.875rem' }}
                aria-label="Filter by inspection confidence"
              >
                {CONFIDENCE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>

            <div style={{ minWidth: '165px' }}>
              <select
                value={policyStatus}
                onChange={(e) => { setPolicyStatus(e.target.value); setPage(1); }}
                className="form-select"
                style={{ minHeight: '40px', fontSize: '0.875rem' }}
                aria-label="Filter by policy status"
              >
                {POLICY_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>
          </div>

          {(searchQuery || threatRisk || securityPosture || inspectionConfidence || policyStatus) && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
              <span>Active filters:</span>
              {searchQuery && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Search: &quot;{searchQuery}&quot;
                </span>
              )}
              {threatRisk && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Threat: {threatRisk}
                </span>
              )}
              {securityPosture && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Posture: {securityPosture}
                </span>
              )}
              {inspectionConfidence && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Confidence: {inspectionConfidence}
                </span>
              )}
              {policyStatus && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Policy: {policyStatus}
                </span>
              )}
              <button
                type="button"
                onClick={() => {
                  setSearchInput('');
                  setSearchQuery('');
                  setThreatRisk('');
                  setSecurityPosture('');
                  setInspectionConfidence('');
                  setPolicyStatus('');
                  setPage(1);
                }}
                className="btn-subtle"
                style={{ fontSize: '0.75rem', color: 'var(--color-action)', textDecoration: 'underline', padding: '2px 4px' }}
              >
                Reset filters
              </button>
            </div>
          )}
        </div>
      </div>

      <ErrorMessage message={error} onRetry={fetchScans} />

      {isLoading ? (
        <div className="card" style={{ padding: '40px' }}>
          <LoadingState message="Loading scan records..." minHeight="160px" />
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          title={searchQuery || threatRisk || securityPosture || inspectionConfidence || policyStatus ? 'No matching scans found' : 'No scan history recorded'}
          description={
            searchQuery || threatRisk || securityPosture || inspectionConfidence || policyStatus
              ? 'Try modifying your search query or dimension filters.'
              : 'Submit target URLs via the scanner to view reports and four-dimensional risk evaluations here.'
          }
          action={
            <Link to="/scanner" className="btn btn-primary" style={{ padding: '8px 16px' }}>
              Open URL Scanner
            </Link>
          }
        />
      ) : (
        <>
          {/* Desktop Table View (>= 768px) */}
          <div className="card desktop-table-wrapper" style={{ padding: 0, overflow: 'hidden' }}>
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Threat</th>
                    <th>Posture</th>
                    <th>Confidence</th>
                    <th>Policy</th>
                    <th>Target URL</th>
                    <th style={{ width: '160px' }}>Inspected At</th>
                    <th style={{ width: '100px', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => (
                    <tr key={scan.id}>
                      <td><DimensionBadge dimension="threatRisk" value={scan.assessment?.threatRisk} /></td>
                      <td><DimensionBadge dimension="securityPosture" value={scan.assessment?.securityPosture} /></td>
                      <td><DimensionBadge dimension="inspectionConfidence" value={scan.assessment?.inspectionConfidence} /></td>
                      <td><DimensionBadge dimension="policyStatus" value={scan.assessment?.policyStatus} /></td>
                      <td>
                        <Link
                          to={`/scans/${scan.id}`}
                          style={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.8125rem',
                            color: 'var(--color-text-primary)',
                            wordBreak: 'break-all',
                            textDecoration: 'none',
                          }}
                        >
                          {scan.url}
                        </Link>
                      </td>
                      <td style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', whiteSpace: 'nowrap' }}>
                        {formatDate(scan.createdAt)}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <Link
                            to={`/scans/${scan.id}`}
                            className="btn btn-secondary"
                            style={{ padding: '4px 8px', minHeight: '32px', fontSize: '0.75rem' }}
                            title="View report"
                          >
                            <ArrowRight size={13} />
                          </Link>
                          <button
                            type="button"
                            onClick={() => setTargetScanToDelete(scan)}
                            className="btn btn-subtle"
                            style={{ padding: '4px 8px', minHeight: '32px', color: 'var(--color-risk-high)' }}
                            title="Delete scan"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Mobile Stacked Cards View (< 768px) */}
          <div className="mobile-cards-wrapper" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {scans.map((scan) => (
              <div
                key={scan.id}
                className="card"
                style={{ padding: '14px', display: 'flex', flexDirection: 'column', gap: '8px' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                  <DimensionBadge dimension="threatRisk" value={scan.assessment?.threatRisk} showPrefix />
                  <DimensionBadge dimension="securityPosture" value={scan.assessment?.securityPosture} showPrefix />
                  <DimensionBadge dimension="inspectionConfidence" value={scan.assessment?.inspectionConfidence} showPrefix />
                  <DimensionBadge dimension="policyStatus" value={scan.assessment?.policyStatus} showPrefix />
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

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', marginTop: '4px', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '8px' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                    {formatDate(scan.createdAt)}
                  </span>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button
                      type="button"
                      onClick={() => setTargetScanToDelete(scan)}
                      className="btn btn-subtle"
                      style={{ padding: '6px 10px', minHeight: '36px', fontSize: '0.75rem', color: 'var(--color-risk-high)' }}
                    >
                      <Trash2 size={14} />
                      <span>Delete</span>
                    </button>

                    <Link
                      to={`/scans/${scan.id}`}
                      className="btn btn-secondary"
                      style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.75rem' }}
                    >
                      <span>View Report</span>
                      <ArrowRight size={14} />
                    </Link>
                  </div>
                </div>
              </div>
            ))}
          </div>

          {pagination.totalPages > 1 && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '12px 16px',
                backgroundColor: 'var(--color-surface)',
                border: '1px solid var(--color-border)',
                borderRadius: 'var(--radius-md)',
                flexWrap: 'wrap',
                gap: '12px',
              }}
            >
              <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
                Page {pagination.page} of {pagination.totalPages} ({pagination.total} total {pagination.total === 1 ? 'scan' : 'scans'})
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  disabled={!pagination.hasPrevPage}
                  onClick={() => setPage((p) => Math.max(p - 1, 1))}
                  className="btn btn-secondary"
                  style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
                >
                  <ChevronLeft size={16} />
                  <span>Previous</span>
                </button>

                <button
                  type="button"
                  disabled={!pagination.hasNextPage}
                  onClick={() => setPage((p) => p + 1)}
                  className="btn btn-secondary"
                  style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
                >
                  <span>Next</span>
                  <ChevronRight size={16} />
                </button>
              </div>
            </div>
          )}
        </>
      )}

      <Modal
        isOpen={!!targetScanToDelete}
        onClose={() => !isDeleting && setTargetScanToDelete(null)}
        title="Delete Scan Record"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <p style={{ fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>
            Are you sure you want to delete this scan record from your historical database?
          </p>

          <div className="code-box" style={{ fontSize: '0.75rem' }}>
            {targetScanToDelete?.url}
          </div>

          {deleteError && <ErrorMessage message={deleteError} />}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '8px' }}>
            <button
              type="button"
              disabled={isDeleting}
              onClick={() => setTargetScanToDelete(null)}
              className="btn btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={isDeleting}
              onClick={handleDeleteConfirm}
              className="btn btn-danger"
            >
              {isDeleting ? 'Deleting...' : 'Delete'}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
