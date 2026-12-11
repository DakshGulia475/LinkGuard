import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Search, Filter, Trash2, ArrowRight, ChevronLeft, ChevronRight, History, Calendar, RefreshCw } from 'lucide-react';
import { scanApi } from '../api/scanApi.js';
import RiskBadge from '../components/RiskBadge.jsx';
import Modal from '../components/Modal.jsx';
import LoadingState from '../components/LoadingState.jsx';
import EmptyState from '../components/EmptyState.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import { formatDate } from '../utils/formatters.js';

const RISK_LEVEL_OPTIONS = [
  { value: '', label: 'All Risk Levels' },
  { value: 'low', label: 'Low Risk' },
  { value: 'medium', label: 'Medium Risk' },
  { value: 'high', label: 'High Risk' },
  { value: 'inconclusive', label: 'Inconclusive' },
];

export default function ScanHistoryPage() {
  const navigate = useNavigate();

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
  const [riskLevel, setRiskLevel] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  // Delete modal state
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
        riskLevel: riskLevel || undefined,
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
  }, [page, riskLevel, searchQuery]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setSearchQuery(searchInput.trim());
  };

  const handleFilterChange = (e) => {
    setRiskLevel(e.target.value);
    setPage(1);
  };

  const handleDeleteConfirm = async () => {
    if (!targetScanToDelete) return;
    setIsDeleting(true);
    setDeleteError('');
    try {
      await scanApi.deleteScan(targetScanToDelete.id);
      setTargetScanToDelete(null);
      // Refresh scans
      fetchScans();
    } catch (err) {
      setDeleteError(err.message || 'Failed to delete scan record.');
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Header */}
      <div>
        <h1 style={{ fontSize: '1.375rem', fontWeight: 600, marginBottom: '6px' }}>
          Scan History
        </h1>
        <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Historical records of all URL security inspections associated with your account.
        </p>
      </div>

      {/* Filter and Search Bar */}
      <div className="card" style={{ padding: '16px' }}>
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '12px',
          }}
          className="history-controls"
        >
          <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Search Input Form */}
            <form onSubmit={handleSearchSubmit} style={{ flex: 1, minWidth: '220px', display: 'flex', gap: '6px' }}>
              <div style={{ position: 'relative', width: '100%' }}>
                <input
                  type="text"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search domain or URL substring..."
                  className="form-input"
                  style={{
                    paddingLeft: '36px',
                    fontSize: '0.875rem',
                    minHeight: '40px',
                  }}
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

            {/* Risk Level Filter Dropdown */}
            <div style={{ minWidth: '160px' }}>
              <select
                value={riskLevel}
                onChange={handleFilterChange}
                className="form-select"
                style={{ minHeight: '40px', fontSize: '0.875rem' }}
                aria-label="Filter by risk level"
              >
                {RISK_LEVEL_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {(searchQuery || riskLevel) && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
              <span>Active filters:</span>
              {searchQuery && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Search: "{searchQuery}"
                </span>
              )}
              {riskLevel && (
                <span className="code-box" style={{ padding: '2px 6px', fontSize: '0.75rem' }}>
                  Risk: {riskLevel}
                </span>
              )}
              <button
                type="button"
                onClick={() => {
                  setSearchInput('');
                  setSearchQuery('');
                  setRiskLevel('');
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

      {/* Content Area */}
      {isLoading ? (
        <div className="card" style={{ padding: '40px' }}>
          <LoadingState message="Loading scan records..." minHeight="160px" />
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          title={searchQuery || riskLevel ? 'No matching scans found' : 'No scan history recorded'}
          description={
            searchQuery || riskLevel
              ? 'Try modifying your search query or risk level filter.'
              : 'Submit target URLs via the scanner to view reports and risk evaluations here.'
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
                    <th style={{ width: '130px' }}>Risk Level</th>
                    <th>Target URL</th>
                    <th style={{ width: '160px' }}>Inspected At</th>
                    <th style={{ width: '110px', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => (
                    <tr key={scan.id}>
                      <td>
                        <RiskBadge riskLevel={scan.assessment?.riskLevel} />
                      </td>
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
                style={{
                  padding: '14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                  <RiskBadge riskLevel={scan.assessment?.riskLevel} />
                  <span style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                    {formatDate(scan.createdAt)}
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

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '8px', marginTop: '4px', borderTop: '1px solid var(--color-border-subtle)', paddingTop: '8px' }}>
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
            ))}
          </div>

          {/* Pagination Controls */}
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

      {/* Delete Confirmation Modal */}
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

      <style>{`
        @media (min-width: 768px) {
          .desktop-table-wrapper { display: block !important; }
          .mobile-cards-wrapper { display: none !important; }
        }
        @media (max-width: 767px) {
          .desktop-table-wrapper { display: none !important; }
          .mobile-cards-wrapper { display: flex !important; }
        }
      `}</style>
    </div>
  );
}
