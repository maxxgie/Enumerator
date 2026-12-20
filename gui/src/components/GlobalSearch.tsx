import React, { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'

interface SearchResult {
  type: string
  label: string
  module: string
  route: string
}

const SEARCH_INDEX: SearchResult[] = [
  // Dashboard
  { type: 'module', label: 'Dashboard', module: 'overview', route: '/overview/dashboard' },
  { type: 'module', label: 'Latest Findings', module: 'overview', route: '/overview/dashboard/findings' },
  { type: 'module', label: 'Queue', module: 'overview', route: '/overview/dashboard/tasks' },
  // Target
  { type: 'module', label: 'Target', module: 'target', route: '/target/target' },
  { type: 'module', label: 'Programs', module: 'target', route: '/target/target/programs' },
  { type: 'module', label: 'Targets', module: 'target', route: '/target/target/targets' },
  { type: 'module', label: 'Scope Rules', module: 'target', route: '/target/target/scope' },
  { type: 'module', label: 'Assets', module: 'target', route: '/target/assets' },
  // Recon
  { type: 'module', label: 'Recon', module: 'recon', route: '/recon/recon' },
  { type: 'module', label: 'Passive Discovery', module: 'recon', route: '/recon/recon/passive' },
  { type: 'module', label: 'Active Discovery', module: 'recon', route: '/recon/recon/active' },
  { type: 'module', label: 'DNS', module: 'recon', route: '/recon/dns' },
  { type: 'module', label: 'Certificates', module: 'recon', route: '/recon/dns/certs' },
  { type: 'module', label: 'Technologies', module: 'recon', route: '/recon/technologies' },
  { type: 'module', label: 'Email Intelligence', module: 'recon', route: '/recon/email' },
  { type: 'module', label: 'Historical Data', module: 'recon', route: '/recon/historical' },
  // Attack Surface
  { type: 'module', label: 'Attack Surface', module: 'surface', route: '/surface/attack-surface' },
  { type: 'module', label: 'Attack Paths', module: 'surface', route: '/surface/attack-paths' },
  { type: 'module', label: 'Web Crawler', module: 'surface', route: '/surface/crawler' },
  { type: 'module', label: 'APIs', module: 'surface', route: '/surface/api' },
  { type: 'module', label: 'GraphQL', module: 'surface', route: '/surface/graphql' },
  { type: 'module', label: 'Parameters', module: 'surface', route: '/surface/parameters' },
  { type: 'module', label: 'JavaScript', module: 'surface', route: '/surface/javascript' },
  { type: 'module', label: 'Network', module: 'surface', route: '/surface/network' },
  { type: 'module', label: 'Cloud', module: 'surface', route: '/surface/cloud' },
  { type: 'module', label: 'Storage', module: 'surface', route: '/surface/storage' },
  // Security
  { type: 'module', label: 'Security Checks', module: 'security', route: '/security/security' },
  { type: 'module', label: 'Authentication', module: 'security', route: '/security/auth' },
  { type: 'module', label: 'Authorization', module: 'security', route: '/security/authz' },
  { type: 'module', label: 'Misconfiguration', module: 'security', route: '/security/misconfig' },
  { type: 'module', label: 'Information Disclosure', module: 'security', route: '/security/disclosure' },
  { type: 'module', label: 'Headers', module: 'security', route: '/security/headers' },
  { type: 'module', label: 'TLS', module: 'security', route: '/security/tls' },
  { type: 'module', label: 'CSP', module: 'security', route: '/security/csp' },
  { type: 'module', label: 'CORS', module: 'security', route: '/security/cors' },
  { type: 'module', label: 'Takeover', module: 'security', route: '/security/takeover' },
  // Findings
  { type: 'module', label: 'Findings', module: 'findings', route: '/findings/findings' },
  { type: 'module', label: 'Evidence', module: 'findings', route: '/findings/evidence' },
  { type: 'module', label: 'Timeline', module: 'findings', route: '/findings/timeline' },
  { type: 'module', label: 'Reports', module: 'findings', route: '/findings/reports' },
  // Automation
  { type: 'module', label: 'Workflows', module: 'automation', route: '/automation/workflows' },
  { type: 'module', label: 'Workers', module: 'automation', route: '/automation/workers' },
  // System
  { type: 'module', label: 'Integrations', module: 'system', route: '/system/integrations' },
  { type: 'module', label: 'Settings', module: 'system', route: '/system/settings' }
]

export function GlobalSearch() {
  const navigate = useNavigate()
  const [isOpen, setIsOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<SearchResult[]>([])
  const [selectedIndex, setSelectedIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const open = () => {
      setIsOpen(true)
      setQuery('')
      setSelectedIndex(0)
      setTimeout(() => inputRef.current?.focus(), 0)
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (((e.metaKey || e.ctrlKey) && e.key === 'k') || e.key === 'F1') {
        e.preventDefault()
        open()
      }
      if (e.key === 'Escape') {
        setIsOpen(false)
      }
    }
    document.addEventListener('keydown', handleKeyDown)
    window.addEventListener('open-search', open)
    return () => {
      document.removeEventListener('keydown', handleKeyDown)
      window.removeEventListener('open-search', open)
    }
  }, [])

  useEffect(() => {
    if (!query) {
      setResults([])
      return
    }
    const filtered = SEARCH_INDEX.filter(r =>
      r.label.toLowerCase().includes(query.toLowerCase()) ||
      r.module.toLowerCase().includes(query.toLowerCase())
    ).slice(0, 10)
    setResults(filtered)
    setSelectedIndex(0)
  }, [query])

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setSelectedIndex(i => Math.min(i + 1, results.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setSelectedIndex(i => Math.max(i - 1, 0))
    } else if (e.key === 'Enter' && results[selectedIndex]) {
      e.preventDefault()
      navigate(results[selectedIndex].route)
      setIsOpen(false)
    } else if (e.key === 'Escape') {
      setIsOpen(false)
    }
  }

  if (!isOpen) return null

  return (
    <div className="backdrop" onClick={() => setIsOpen(false)}>
      <div
        className="dialog"
        style={{ maxWidth: '720px', maxHeight: '60vh' }}
        onClick={e => e.stopPropagation()}
      >
        <div className="dialog-h">
          <span>Global Search</span>
          <span className="x" onClick={() => setIsOpen(false)}>×</span>
        </div>
        <div className="dialog-b" style={{ padding: 0 }}>
          <input
            ref={inputRef}
            type="search"
            value={query}
            onChange={e => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Search modules, screens, actions... (⌘K)"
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
            {results.length === 0 && query && (
              <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>
                No results for "{query}"
              </div>
            )}
            {results.map((result, i) => (
              <button
                key={result.route}
                onClick={() => { navigate(result.route); setIsOpen(false) }}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  padding: '10px 16px',
                  border: 'none',
                  background: i === selectedIndex ? 'var(--burp-tint)' : 'transparent',
                  color: 'var(--text)',
                  fontSize: '13px',
                  cursor: 'pointer',
                  borderBottom: '1px solid var(--line-soft)'
                }}
                onMouseEnter={() => setSelectedIndex(i)}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>{result.label}</span>
                  <span style={{ color: 'var(--muted)', fontSize: '11px', textTransform: 'uppercase' }}>{result.module}</span>
                </div>
              </button>
            ))}
            {results.length === 0 && !query && (
              <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>
                Press <kbd style={{ margin: '0 4px', padding: '2px 6px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px' }}>⌘K</kbd> to search modules, screens, and actions
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}