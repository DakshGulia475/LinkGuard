import React from 'react';
import { NavLink } from 'react-router-dom';
import { LayoutDashboard, Search, History, User } from 'lucide-react';

const BOTTOM_NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scanner', label: 'Scanner', icon: Search },
  { to: '/history', label: 'History', icon: History },
  { to: '/account', label: 'Account', icon: User },
];

export default function BottomNav() {
  return (
    <nav
      style={{
        position: 'fixed',
        bottom: 0,
        left: 0,
        right: 0,
        backgroundColor: 'var(--color-surface)',
        borderTop: '1px solid var(--color-border)',
        zIndex: 100,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-around',
        height: 'var(--bottombar-height)',
        paddingBottom: 'env(safe-area-inset-bottom, 0px)',
        boxShadow: '0 -2px 6px rgba(32, 41, 35, 0.03)',
      }}
      aria-label="Mobile primary navigation"
    >
      {BOTTOM_NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            style={({ isActive }) => ({
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '3px',
              padding: '6px 12px',
              minHeight: 'var(--min-touch-size)',
              minWidth: 'var(--min-touch-size)',
              textDecoration: 'none',
              color: isActive ? 'var(--color-action)' : 'var(--color-text-secondary)',
              fontSize: '0.6875rem',
              fontWeight: isActive ? 600 : 500,
            })}
          >
            <Icon size={19} />
            <span>{item.label}</span>
          </NavLink>
        );
      })}
    </nav>
  );
}
