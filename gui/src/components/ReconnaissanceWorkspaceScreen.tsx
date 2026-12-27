import { useCallback, useEffect, useState } from 'react'
import { PassiveSubdomainDiscoveryScreen } from './PassiveSubdomainDiscoveryScreen'
import { ReconCapabilityScreen, type ReconCapability } from './ReconCapabilityScreen'
import {
  ReconFeedResultsScreen, ReconHistoryScreen, ReconInventoryScreen,
  ReconRelationshipsScreen, ReconStatsScreen, ReconTargetsScreen,
} from './ReconWorkspaceViews'

const PASSIVE_CAP: ReconCapability = {
  id: 'passive-subdomain-discovery',
  label: 'Passive Subdomain Discovery',
  description: 'Discover subdomains using passive sources',
  category: 'Recon',
  kind: 'passive',
  settings: [],
}

// Legacy feed targets used by the passive discovery screen map to the new capabilities.
const LEGACY_FEED_MAP: Record<string, string> = {
  'active-dns-discovery': 'dns-resolution',
  'dns-validation': 'dns-enumeration',
  'http-discovery': 'service-discovery',
}

const FEED_PREFIX = 'fedTargets:'

export function ReconnaissanceWorkspaceScreen() {
  const [capabilities, setCapabilities] = useState<ReconCapability[]>([])
  const [savedValues, setSavedValues] = useState<Record<string, any>>({})
  const [activeCapability, setActiveCapability] = useState('passive-subdomain-discovery')
  const [fedValues, setFedValues] = useState<Record<string, string[]>>({})
  const [feedNonce, setFeedNonce] = useState(0)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const res = await fetch('/api/gui/recon/capabilities')
        const data = await res.json()
        if (cancelled) return
        setCapabilities(Array.isArray(data.capabilities) ? data.capabilities : [])
        setSavedValues(data.saved_values || {})
      } catch {
        if (!cancelled) setCapabilities([])
      } finally {
        if (!cancelled) setLoading(false)
      }
    })()
    try {
      const restored: Record<string, string[]> = {}
      for (let i = 0; i < sessionStorage.length; i++) {
        const key = sessionStorage.key(i)
        if (key && key.startsWith(FEED_PREFIX)) {
          const vals = JSON.parse(sessionStorage.getItem(key) || '[]')
          if (Array.isArray(vals) && vals.length) restored[key.slice(FEED_PREFIX.length)] = vals.map(String)
        }
      }
      if (Object.keys(restored).length) setFedValues(prev => ({ ...prev, ...restored }))
    } catch {
      // ignore storage errors
    }
    return () => { cancelled = true }
  }, [])

  const allCaps: ReconCapability[] = [PASSIVE_CAP, ...capabilities]
  const activeDef = allCaps.find(c => c.id === activeCapability) || PASSIVE_CAP
  const scanCaps = capabilities.filter(c => c.kind === 'scan').map(c => ({ id: c.id, label: c.label }))

  const handleFeedTo = useCallback((capId: string, findings: any[]) => {
    const target = LEGACY_FEED_MAP[capId] || capId
    const values = Array.from(new Set((findings || [])
      .map((f: any) => String(f?.value ?? f?.subdomain ?? f ?? '').trim())
      .filter(Boolean)))
    if (!values.length) return
    setFedValues(prev => ({ ...prev, [target]: values }))
    try { sessionStorage.setItem(FEED_PREFIX + target, JSON.stringify(values)) } catch { /* ignore */ }
    setFeedNonce(n => n + 1)
    setActiveCapability(target)
  }, [])

  const clearFed = useCallback((capId: string) => {
    setFedValues(prev => {
      const next = { ...prev }
      delete next[capId]
      return next
    })
    try { sessionStorage.removeItem(FEED_PREFIX + capId) } catch { /* ignore */ }
  }, [])

  const handleOpen = (capId: string) => {
    setFeedNonce(n => n + 1)
    setActiveCapability(capId)
  }

  const handleSettingsSaved = useCallback((capId: string, values: Record<string, any>) => {
    setSavedValues(prev => ({ ...prev, [capId]: values }))
  }, [])

  const renderContent = () => {
    if (loading && capabilities.length === 0 && activeDef.kind !== 'passive') {
      return <div style={{ padding: 24, color: '#888', fontSize: 12 }}>Loading recon capabilities...</div>
    }
    if (activeDef.kind === 'passive') {
      return <PassiveSubdomainDiscoveryScreen onFeedTo={handleFeedTo} />
    }
    switch (activeDef.kind) {
      case 'targets':
        return <ReconTargetsScreen />
      case 'inventory':
        return <ReconInventoryScreen />
      case 'relationships':
        return <ReconRelationshipsScreen />
      case 'statistics':
        return <ReconStatsScreen />
      case 'history':
        return <ReconHistoryScreen capabilities={scanCaps} onRerun={handleFeedTo} />
      case 'feed':
        return <ReconFeedResultsScreen capabilities={allCaps} fedValues={fedValues} onOpen={handleOpen} onClear={clearFed} />
      case 'scan':
        return (
          <ReconCapabilityScreen
            key={activeDef.id}
            capability={activeDef}
            savedValues={savedValues[activeDef.id] || {}}
            fedTargets={fedValues[activeDef.id] || []}
            feedNonce={feedNonce}
            capabilities={capabilities}
            onFeedTo={handleFeedTo}
            onSettingsSaved={handleSettingsSaved}
          />
        )
      default:
        return <div style={{ padding: 24, color: '#888', fontSize: 12 }}>This workspace is not available.</div>
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid #333', overflowX: 'auto', background: '#1a1a1a' }}>
        {allCaps.map(cap => (
          <button
            key={cap.id}
            onClick={() => setActiveCapability(cap.id)}
            title={cap.description}
            style={{
              padding: '4px 9px',
              background: activeCapability === cap.id ? '#2a2a2a' : 'transparent',
              border: 'none',
              borderBottom: activeCapability === cap.id ? '2px solid #4a9eff' : '2px solid transparent',
              color: activeCapability === cap.id ? '#fff' : '#888',
              cursor: 'pointer',
              fontSize: 11,
              whiteSpace: 'nowrap',
            }}
          >
            {cap.label}
            {fedValues[cap.id]?.length ? <span style={{ marginLeft: 6, fontSize: 10, color: '#4a9eff' }}>({fedValues[cap.id].length})</span> : null}
          </button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: 'auto' }}>
        {renderContent()}
      </div>
    </div>
  )
}
