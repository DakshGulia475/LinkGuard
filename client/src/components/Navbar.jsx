import React from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { Shield, LogIn, UserPlus, LogOut } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';

export default function Navbar() {
  const { isAuthenticated, user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <header
      style={{
        backgroundColor: 'var(--color-surface)',
        borderBottom: '1px solid var(--color-border)',
        position: 'sticky',
        top: 0,
        zIndex: 50,
      }}
    >
      <div
        className="container"
        style={{
          height: 'var(--topbar-height)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <Link
          to="/"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            textDecoration: 'none',
            color: 'var(--color-text-primary)',
            fontWeight: 700,
            fontSize: '1.0625rem',
            letterSpacing: '-0.02em',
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

        <nav style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          {isAuthenticated ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span
                style={{
                  fontSize: '0.8125rem',
                  color: 'var(--color-text-secondary)',
                  display: 'none',
                }}
                className="desktop-user-email"
              >
                {user?.email}
              </span>
              <NavLink
                to="/dashboard"
                className="btn btn-secondary"
                style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
              >
                Dashboard
              </NavLink>
              <button
                type="button"
                onClick={handleLogout}
                className="btn btn-subtle"
                style={{ padding: '6px 10px', minHeight: '36px', fontSize: '0.8125rem' }}
                title="Log out"
              >
                <LogOut size={15} />
              </button>
            </div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Link
                to="/login"
                className="btn btn-subtle"
                style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
              >
                <LogIn size={15} />
                <span>Log In</span>
              </Link>
              <Link
                to="/register"
                className="btn btn-primary"
                style={{ padding: '6px 12px', minHeight: '36px', fontSize: '0.8125rem' }}
              >
                <UserPlus size={15} />
                <span>Register</span>
              </Link>
            </div>
          )}
        </nav>
      </div>
    </header>
  );
}
