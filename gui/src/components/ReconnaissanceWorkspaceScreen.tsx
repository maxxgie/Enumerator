import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { PassiveSubdomainDiscoveryScreen } from './PassiveSubdomainDiscoveryScreen'

const CAPABILITIES = [
  { id: 'passive-subdomain-discovery', label: 'Passive Subdomain Discovery', description: 'Discover subdomains using passive sources' },
  { id: 'active-dns-discovery', label: 'Active DNS Discovery', description: 'Actively resolve and discover subdomains' },
  { id: 'dns-validation', label: 'DNS Validation', description: 'Validate discovered subdomains' },
  { id: 'http-discovery', label: 'HTTP Service Discovery', description: 'Discover HTTP/HTTPS services' },
  { id: 'technology-fingerprinting', label: 'Technology Fingerprinting', description: 'Identify technologies and frameworks' },
  { id: 'web-crawling', label: 'Web Crawling', description: 'Crawl web applications' },
  { id: 'javascript-discovery', label: 'JavaScript Discovery', description: 'Discover JavaScript files and endpoints' },
  { id: 'screenshot-collection', label: 'Screenshot Collection', description: 'Capture screenshots of web services' },
  { id: 'tls-analysis', label: 'TLS Analysis', description: 'Analyze TLS configurations' },
]

export function ReconnaissanceWorkspaceScreen() {
  const location = useLocation()
  const navigate = useNavigate()
  const [activeCapability, setActiveCapability] = useState('passive-subdomain-discovery')
  const [fedFindings, setFedFindings] = useState<Record<string, any[]>>({})

  // Accept a feed handoff from the passive discovery screen.
  useEffect(() => {
    const params = new URLSearchParams(location.search)
    const feed = params.get('feed')
    if (!feed) return
    let findings: any[] = []
    try {
      const raw = sessionStorage.getItem(`fedSubdomains:${feed}`)
      if (raw) findings = JSON.parse(raw)
    } catch { findings = [] }
    if (findings.length) {
      setFedFindings(prev => ({ ...prev, [feed]: findings }))
      setActiveCapability(feed)
    }
    // Clean the query param without reloading.
    params.delete('feed')
    const next = params.toString()
    navigate(`/recon/recon${next ? '?' + next : ''}`, { replace: true })
  }, [location.search, navigate])

  const handleFeedTo = (capabilityId: string, findings: any[]) => {
    setFedFindings(prev => ({ ...prev, [capabilityId]: findings }))
    setActiveCapability(capabilityId)
  }

  const clearFed = (capabilityId: string) => {
    setFedFindings(prev => {
      const next = { ...prev }
      delete next[capabilityId]
      return next
    })
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      {/* Capability tabs */}
      <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid #333', overflowX: 'auto', background: '#1a1a1a' }}>
        {CAPABILITIES.map(cap => (
          <button
            key={cap.id}
            onClick={() => setActiveCapability(cap.id)}
            title={cap.description}
            style={{
              padding: '10px 16px',
              background: activeCapability === cap.id ? '#2a2a2a' : 'transparent',
              border: 'none',
              borderBottom: activeCapability === cap.id ? '2px solid #4a9eff' : '2px solid transparent',
              color: activeCapability === cap.id ? '#fff' : '#888',
              cursor: 'pointer',
              fontSize: 12,
              whiteSpace: 'nowrap',
            }}
          >
            {cap.label}
            {fedFindings[cap.id] && <span style={{ marginLeft: 6, fontSize: 10, color: '#4a9eff' }}>({fedFindings[cap.id].length})</span>}
          </button>
        ))}
      </div>

      {/* Capability content */}
      <div style={{ flex: 1, overflow: 'auto' }}>
        {activeCapability === 'passive-subdomain-discovery' ? (
          <PassiveSubdomainDiscoveryScreen onFeedTo={handleFeedTo} />
        ) : fedFindings[activeCapability] ? (
          <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <h3 style={{ margin: 0 }}>{CAPABILITIES.find(c => c.id === activeCapability)?.label} — Fed Results</h3>
            <p style={{ color: '#888', fontSize: 12, margin: 0 }}>
              Received {fedFindings[activeCapability].length} subdomains from Passive Subdomain Discovery.
            </p>
            <div style={{ display: 'flex', gap: 8 }}>
              <button style={{ padding: '4px 12px', fontSize: 12 }} onClick={() => {
                const blob = new Blob([JSON.stringify(fedFindings[activeCapability], null, 2)], { type: 'application/json' })
                const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = `${activeCapability}.json`; a.click(); URL.revokeObjectURL(url)
              }}>Export JSON</button>
              <button style={{ padding: '4px 12px', fontSize: 12 }} onClick={() => {
                navigator.clipboard.writeText(fedFindings[activeCapability].map((f: any) => f.subdomain).join('\\n'))
              }}>Copy All</button>
              <button style={{ padding: '4px 12px', fontSize: 12 }} onClick={() => clearFed(activeCapability)}>Clear</button>
            </div>
            <div style={{ maxHeight: 400, overflow: 'auto', border: '1px solid #333', borderRadius: 8 }}>
              <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #444', position: 'sticky', top: 0, background: '#1a1a1a' }}>
                    <th style={{ textAlign: 'left', padding: 6 }}>Subdomain</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {fedFindings[activeCapability].map((f: any, i: number) => (
                    <tr key={i} style={{ borderBottom: '1px solid #222' }}>
                      <td style={{ padding: 6, fontFamily: 'monospace' }}>{f.subdomain}</td>
                      <td style={{ padding: 6, color: '#888' }}>{f.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div style={{ padding: 40, textAlign: 'center', color: '#888' }}>
            <h3>{CAPABILITIES.find(c => c.id === activeCapability)?.label}</h3>
            <p>This capability is coming soon.</p>
            <p style={{ fontSize: 12 }}>Use "Feed from Passive Subdomain Discovery" to load results from a previous scan.</p>
          </div>
        )}
      </div>
    </div>
  )
}