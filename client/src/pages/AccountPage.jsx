import React from 'react';
import { useNavigate } from 'react-router-dom';
import { User, LogOut, Shield, Key } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';

export default function AccountPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div style={{ maxWidth: '640px', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div>
        <h1 style={{ fontSize: '1.375rem', fontWeight: 600, marginBottom: '6px' }}>
          Account & Security
        </h1>
        <p style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
          Manage your LinkGuard authentication session and credentials.
        </p>
      </div>

      <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div
            style={{
              width: '44px',
              height: '44px',
              borderRadius: '50%',
              backgroundColor: 'var(--color-action-light)',
              color: 'var(--color-action)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <User size={22} />
          </div>
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Authenticated User
            </div>
            <div style={{ fontSize: '1rem', fontWeight: 600, color: 'var(--color-text-primary)' }}>
              {user?.email || 'user@example.com'}
            </div>
          </div>
        </div>

        <div style={{ borderTop: '1px solid var(--color-border-subtle)', paddingTop: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginBottom: '4px' }}>
              Account Identifier
            </div>
            <div className="code-box">
              {user?.id || '—'}
            </div>
          </div>

          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginBottom: '4px' }}>
              Authorization Strategy
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
              JWT Bearer token attached to all HTTP requests via centralized Axios interceptors. Tokens expire automatically after 24 hours.
            </div>
          </div>
        </div>

        <div style={{ borderTop: '1px solid var(--color-border-subtle)', paddingTop: '16px' }}>
          <button
            type="button"
            onClick={handleLogout}
            className="btn btn-danger"
            style={{ minHeight: '44px', padding: '10px 18px' }}
          >
            <LogOut size={16} />
            <span>Sign Out of LinkGuard</span>
          </button>
        </div>
      </div>

      <div className="card-muted" style={{ padding: '16px 20px' }}>
        <h4 style={{ fontSize: '0.8125rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: '4px', letterSpacing: '0.03em' }}>
          Security & Privacy
        </h4>
        <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
          Your scan history is private and tied directly to your account. Tokens are stored in your browser's local session and never printed to console logs or shared across origins.
        </p>
      </div>
    </div>
  );
}
