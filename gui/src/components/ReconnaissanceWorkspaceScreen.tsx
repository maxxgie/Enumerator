import { useState } from 'react'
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
  const [activeCapability, setActiveCapability] = useState('passive-subdomain-discovery')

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
          </button>
        ))}
      </div>

      {/* Capability content */}
      <div style={{ flex: 1, overflow: 'auto' }}>
        {activeCapability === 'passive-subdomain-discovery' ? (
          <PassiveSubdomainDiscoveryScreen />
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
