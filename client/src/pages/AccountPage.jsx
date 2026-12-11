import React from 'react';
import { useNavigate } from 'react-router-dom';
import { User, LogOut, ShieldCheck } from 'lucide-react';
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
          Manage your LinkGuard account details and active session.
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
              flexShrink: 0,
            }}
          >
            <User size={22} />
          </div>
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Signed-In Email
            </div>
            <div style={{ fontSize: '1rem', fontWeight: 600, color: 'var(--color-text-primary)', wordBreak: 'break-word' }}>
              {user?.email || 'Authenticated User'}
            </div>
          </div>
        </div>

        <div style={{ borderTop: '1px solid var(--color-border-subtle)', paddingTop: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
            <ShieldCheck size={18} style={{ color: 'var(--color-action)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--color-text-primary)', marginBottom: '2px' }}>
                Active Session
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
                Your session is active and automatically expires after 24 hours for your protection. Sign out below when using a shared device.
              </div>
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
          Your scan reports and history are private and accessible only while signed in to your account. Signing out immediately ends your session on this browser.
        </p>
      </div>
    </div>
  );
}
