import React, { useState } from 'react';
import { Copy, Check, ExternalLink } from 'lucide-react';

export default function UrlDisplay({ url, maxLines = null, showExternal = false }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback if clipboard API is unavailable
    }
  };

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        gap: '8px',
        backgroundColor: 'var(--color-surface-muted)',
        border: '1px solid var(--color-border)',
        borderRadius: 'var(--radius-md)',
        padding: '8px 12px',
        width: '100%',
        boxSizing: 'border-box',
        overflow: 'hidden',
      }}
    >
      <span
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: '0.8125rem',
          color: 'var(--color-text-primary)',
          wordBreak: 'break-all',
          overflowWrap: 'anywhere',
          lineHeight: 1.45,
          flex: 1,
        }}
      >
        {url}
      </span>
      <div style={{ display: 'flex', alignItems: 'center', gap: '4px', flexShrink: 0 }}>
        {showExternal && (
          <a
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            title="Open URL in new tab"
            aria-label="Open URL in new tab"
            className="btn-subtle"
            style={{
              padding: '6px',
              minHeight: '32px',
              minWidth: '32px',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--color-text-secondary)',
            }}
          >
            <ExternalLink size={14} />
          </a>
        )}
        <button
          type="button"
          onClick={handleCopy}
          title={copied ? 'Copied to clipboard' : 'Copy URL'}
          aria-label={copied ? 'Copied to clipboard' : 'Copy URL'}
          className="btn-subtle"
          style={{
            padding: '6px',
            minHeight: '32px',
            minWidth: '32px',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            borderRadius: 'var(--radius-sm)',
            color: copied ? 'var(--color-action)' : 'var(--color-text-secondary)',
            backgroundColor: copied ? 'var(--color-action-light)' : 'transparent',
          }}
        >
          {copied ? <Check size={14} /> : <Copy size={14} />}
        </button>
      </div>
    </div>
  );
}
