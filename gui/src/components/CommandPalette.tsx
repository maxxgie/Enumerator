import React, { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'

interface Command {
  id: string
  label: string
  category: string
  keywords?: string
  action: () => void
}

export function CommandPalette() {
  const navigate = useNavigate()
  const [isOpen, setIsOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  const commands: Command[] = [
    // Navigation
    { id: 'nav-dashboard', label: 'Go to Dashboard', category: 'Navigation', action: () => navigate('/overview/dashboard') },
    { id: 'nav-target', label: 'Go to Target', category: 'Navigation', action: () => navigate('/target/target') },
    { id: 'nav-recon', label: 'Go to Recon', category: 'Navigation', action: () => navigate('/recon/recon') },
    { id: 'nav-surface', label: 'Go to Attack Surface', category: 'Navigation', action: () => navigate('/surface/attack-surface') },
    { id: 'nav-security', label: 'Go to Security', category: 'Navigation', action: () => navigate('/security/security') },
    { id: 'nav-findings', label: 'Go to Findings', category: 'Navigation', action: () => navigate('/findings/findings') },
    { id: 'nav-automation', label: 'Go to Automation', category: 'Navigation', action: () => navigate('/automation/workflows') },
    { id: 'nav-system', label: 'Go to System', category: 'Navigation', action: () => navigate('/system/settings') },
    // Layout
    { id: 'layout-reset', label: 'Reset Dock Layout', category: 'Layout', action: () => window.dispatchEvent(new CustomEvent('reset-dock-layout')) },
    // View
    { id: 'view-toggle-auto-refresh', label: 'Toggle Auto-Refresh', category: 'View', action: () => window.dispatchEvent(new CustomEvent('toggle-auto-refresh')) },
    { id: 'view-show-mini-player', label: 'Show Scan Mini Player', category: 'View', action: () => window.dispatchEvent(new CustomEvent('show-scan-miniplayer')) },
    { id: 'view-open-bookmarks', label: 'Open Bookmarks', category: 'View', action: () => window.dispatchEvent(new CustomEvent('open-bookmarks')) },
    { id: 'view-open-recent', label: 'Open Recent Items', category: 'View', action: () => window.dispatchEvent(new CustomEvent('open-recent-items')) },
    { id: 'layout-presets', label: 'Manage Workspace Presets', category: 'Layout', action: () => window.dispatchEvent(new CustomEvent('open-presets')) },
    { id: 'layout-close-all-tabs', label: 'Close All Workspace Tabs', category: 'Layout', action: () => window.dispatchEvent(new CustomEvent('close-all-workspace-tabs')) },
    // Data
    { id: 'data-refresh', label: 'Refresh Current Module Data', category: 'Data', action: () => window.dispatchEvent(new CustomEvent('refresh-data')) },
    { id: 'search-open', label: 'Open Global Search', category: 'Data', action: () => window.dispatchEvent(new CustomEvent('open-search')) },
    // Panels
    { id: 'shortcuts-open', label: 'Show Keyboard Shortcuts', category: 'Help', action: () => window.dispatchEvent(new CustomEvent('open-shortcuts')) },
  ]

  useEffect(() => {
    const open = () => {
      setIsOpen(true)
      setQuery('')
      setSelectedIndex(0)
      setTimeout(() => inputRef.current?.focus(), 0)
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'P' || e.key === 'p')) {
        e.preventDefault()
        open()
      }
      if (e.key === 'Escape') setIsOpen(false)
    }
    document.addEventListener('keydown', handleKeyDown)
    window.addEventListener('open-command-palette', open)
    return () => {
      document.removeEventListener('keydown', handleKeyDown)
      window.removeEventListener('open-command-palette', open)
    }
  }, [])

  const filtered = query
    ? commands.filter(c =>
        c.label.toLowerCase().includes(query.toLowerCase()) ||
        c.category.toLowerCase().includes(query.toLowerCase()) ||
        (c.keywords || '').toLowerCase().includes(query.toLowerCase())
      )
    : commands

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setSelectedIndex(i => Math.min(i + 1, filtered.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setSelectedIndex(i => Math.max(i - 1, 0))
    } else if (e.key === 'Enter' && filtered[selectedIndex]) {
      e.preventDefault()
      filtered[selectedIndex].action()
      setIsOpen(false)
    } else if (e.key === 'Escape') {
      setIsOpen(false)
    }
  }

  if (!isOpen) return null

  return (
    <div className="backdrop" onClick={() => setIsOpen(false)} style={{ zIndex: 1001 }}>
      <div className="dialog" style={{ maxWidth: '640px', maxHeight: '60vh' }} onClick={e => e.stopPropagation()}>
        <div className="dialog-h">
          <span>Command Palette</span>
          <span className="x" onClick={() => setIsOpen(false)}>×</span>
        </div>
        <div className="dialog-b" style={{ padding: 0 }}>
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={e => { setQuery(e.target.value); setSelectedIndex(0) }}
            onKeyDown={handleKeyDown}
            placeholder="Type a command... (Ctrl+Shift+P)"
            style={{
              width: '100%',
              padding: '12px 16px',
              fontSize: '14px',
              border: 'none',
              borderBottom: '1px solid var(--line)',
              background: 'var(--panel)',
              color: 'var(--text)',
              outline: 'none'
            }}
            autoFocus
          />
          <div style={{ maxHeight: '400px', overflow: 'auto' }}>
            {filtered.length === 0 && (
              <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>
                No commands match "{query}"
              </div>
            )}
            {filtered.map((cmd, i) => (
              <button
                key={cmd.id}
                onClick={() => { cmd.action(); setIsOpen(false) }}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  padding: '10px 16px',
                  border: 'none',
                  background: i === selectedIndex ? 'var(--burp-tint)' : 'transparent',
                  color: 'var(--text)',
                  fontSize: '13px',
                  cursor: 'pointer',
                  borderBottom: '1px solid var(--line-soft)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center'
                }}
                onMouseEnter={() => setSelectedIndex(i)}
              >
                <span>{cmd.label}</span>
                <span style={{ color: 'var(--muted)', fontSize: '11px', textTransform: 'uppercase' }}>{cmd.category}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
