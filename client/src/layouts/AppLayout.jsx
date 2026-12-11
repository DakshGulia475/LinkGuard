import React from 'react';
import { Outlet, Link, useNavigate } from 'react-router-dom';
import Sidebar from '../components/Sidebar.jsx';
import BottomNav from '../components/BottomNav.jsx';
import { Shield, LogOut } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';

export default function AppLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div
      style={{
        display: 'flex',
        minHeight: '100vh',
        backgroundColor: 'var(--color-bg)',
        overflowX: 'hidden',
      }}
    >
      {/* Desktop Sidebar (Controlled via CSS class .desktop-sidebar) */}
      <div className="desktop-sidebar">
        <Sidebar />
      </div>

      {/* Main Content Area */}
      <div
        style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          minWidth: 0,
          minHeight: '100vh',
        }}
      >
        {/* Mobile Top Header (Controlled via CSS class .mobile-topbar) */}
        <header
          className="mobile-topbar"
          style={{
            height: 'var(--topbar-height)',
            backgroundColor: 'var(--color-surface)',
            borderBottom: '1px solid var(--color-border)',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '0 16px',
            position: 'sticky',
            top: 0,
            zIndex: 40,
          }}
        >
          <Link
            to="/dashboard"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              textDecoration: 'none',
              color: 'var(--color-text-primary)',
              fontWeight: 700,
              fontSize: '1rem',
            }}
          >
            <div
              style={{
                width: '28px',
                height: '28px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--color-action)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#FFFFFF',
              }}
            >
              <Shield size={16} />
            </div>
            <span>LinkGuard</span>
          </Link>

          <button
            type="button"
            onClick={handleLogout}
            className="btn btn-subtle"
            style={{ padding: '6px 10px', minHeight: '36px', fontSize: '0.75rem' }}
            title="Log out"
            aria-label="Log out"
          >
            <LogOut size={16} />
          </button>
        </header>

        {/* Page Content */}
        <main
          className="app-main-content"
          style={{
            flex: 1,
            width: '100%',
            maxWidth: 'var(--max-content-width)',
            margin: '0 auto',
            boxSizing: 'border-box',
          }}
        >
          <Outlet />
        </main>

        {/* Mobile Bottom Navigation (Controlled via CSS class .mobile-bottomnav) */}
        <div className="mobile-bottomnav">
          <BottomNav />
        </div>
      </div>
    </div>
  );
}
