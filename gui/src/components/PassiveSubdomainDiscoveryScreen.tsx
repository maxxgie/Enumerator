import { useEffect, useState } from 'react'
interface Setting {
  id: string
  display_name: string
  description: string
  control_type: string
  default_value: any
  validation_rules: Record<string, any>
  category: string
}

interface Provider {
  id: string
  name: string
  description: string
  requires_api: boolean
}

export function PassiveSubdomainDiscoveryScreen() {
  const [settings, setSettings] = useState<Setting[]>([])
  const [providers, setProviders] = useState<Provider[]>([])
  const [values, setValues] = useState<Record<string, any>>({})
  const [status, setStatus] = useState<'ready' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'>('ready')
  const [findings, setFindings] = useState<string[]>([])
  const [logs, setLogs] = useState<string[]>([])
  const [stats] = useState<Record<string, any>>({})
  const [target, setTarget] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    (async () => {
      try {
        const response = await fetch('/api/gui/recon/passive-subdomain/settings')
        const res = await response.json()
        setSettings(res.settings || [])
        setProviders(res.providers || [])
        const defaults: Record<string, any> = {}
        for (const s of (res.settings || [])) {
          defaults[s.id] = s.default_value
        }
        setValues(defaults)
      } catch (e) {
        console.error('Failed to load settings', e)
      } finally {
        setLoading(false)
      }
    })()
  }, [])

  const handleValueChange = (id: string, value: any) => {
    setValues(prev => ({ ...prev, [id]: value }))
  }

  const handleRun = async () => {
    setStatus('running')
    setFindings([])
    setLogs([])
    // In a real implementation, this would trigger the engine via the job queue
    setLogs(prev => [...prev, `[${new Date().toISOString()}] Starting Passive Subdomain Discovery for ${target}`])
  }

  const handlePause = () => setStatus('paused')
  const handleCancel = () => setStatus('cancelled')
  const handleResume = () => setStatus('running')

  const grouped = settings.reduce((acc, s) => {
    if (!acc[s.category]) acc[s.category] = []
    acc[s.category].push(s)
    return acc
  }, {} as Record<string, Setting[]>)

  const renderControl = (s: Setting) => {
    const val = values[s.id]
    switch (s.control_type) {
      case 'checkbox':
        return <input type="checkbox" checked={!!val} onChange={e => handleValueChange(s.id, e.target.checked)} />
      case 'slider':
        return <input type="range" min={s.validation_rules?.min ?? 0} max={s.validation_rules?.max ?? 100} step={s.validation_rules?.step ?? 1} value={val ?? 0} onChange={e => handleValueChange(s.id, Number(e.target.value))} />
      case 'number':
        return <input type="number" min={s.validation_rules?.min} max={s.validation_rules?.max} value={val ?? ''} onChange={e => handleValueChange(s.id, Number(e.target.value))} />
      case 'multiselect':
        return <select multiple value={val || []} onChange={e => handleValueChange(s.id, Array.from(e.target.selectedOptions, o => o.value))} style={{ minHeight: 80 }}>
          {providers.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      case 'text':
        return <input type="text" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} />
      case 'password':
        return <input type="password" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} />
      case 'dropdown':
        return <select value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)}>
          {(s.validation_rules?.options || []).map((o: string) => <option key={o} value={o}>{o}</option>)}
        </select>
      default:
        return <input type="text" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} />
    }
  }

  if (loading) return <div style={{ padding: 20 }}>Loading capability settings...</div>

  return (
    <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 20 }}>
      <h2>Passive Subdomain Discovery</h2>
      <p style={{ color: '#888' }}>Discover subdomains using passive sources. No active probing is performed.</p>

      {/* Target */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Target</h3>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <input type="text" placeholder="example.com" value={target} onChange={e => setTarget(e.target.value)} style={{ flex: 1 }} />
          <button onClick={handleRun} disabled={status === 'running' || !target}>Run</button>
          {status === 'running' && <button onClick={handlePause}>Pause</button>}
          {status === 'paused' && <button onClick={handleResume}>Resume</button>}
          {(status === 'running' || status === 'paused') && <button onClick={handleCancel}>Cancel</button>}
        </div>
        <div style={{ marginTop: 8, fontSize: 12, color: '#888' }}>Status: {status}</div>
      </div>

      {/* Discovery Configuration */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Discovery Configuration</h3>
        {Object.entries(grouped).map(([cat, items]) => (
          <div key={cat} style={{ marginBottom: 16 }}>
            <h4 style={{ borderBottom: '1px solid #444', paddingBottom: 4 }}>{cat}</h4>
            {items.map(s => (
              <div key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 8 }}>
                <label style={{ flex: 1, fontSize: 13 }}>{s.display_name}</label>
                <div style={{ width: 200 }}>{renderControl(s)}</div>
                <span style={{ fontSize: 11, color: '#666', width: 200 }}>{s.description}</span>
              </div>
            ))}
          </div>
        ))}
      </div>

      {/* Provider Management */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Provider Management</h3>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 8 }}>
          {providers.map(p => (
            <div key={p.id} style={{ border: '1px solid #444', borderRadius: 4, padding: 8, fontSize: 12 }}>
              <div style={{ fontWeight: 'bold' }}>{p.name}</div>
              <div style={{ color: '#888' }}>{p.description}</div>
              {p.requires_api && <div style={{ color: '#f80', fontSize: 11 }}>Requires API key</div>}
            </div>
          ))}
        </div>
      </div>

      {/* Execution Panel */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Execution</h3>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8, fontSize: 12 }}>
          <div>Status: {status}</div>
          <div>Subdomains Found: {findings.length}</div>
          <div>Elapsed: {stats.elapsed || '0s'}</div>
          <div>Speed: {stats.speed || '0/s'}</div>
        </div>
      </div>

      {/* Live Output */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Live Output</h3>
        <div style={{ background: '#111', color: '#0f0', fontFamily: 'monospace', fontSize: 12, height: 200, overflow: 'auto', padding: 8, borderRadius: 4 }}>
          {logs.length === 0 ? <div style={{ color: '#555' }}>No output yet</div> : logs.map((l, i) => <div key={i}>{l}</div>)}
        </div>
      </div>

      {/* Live Findings */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Live Findings ({findings.length})</h3>
        <div style={{ maxHeight: 300, overflow: 'auto' }}>
          <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ borderBottom: '1px solid #444' }}>
                <th style={{ textAlign: 'left', padding: 4 }}>Subdomain</th>
                <th style={{ textAlign: 'left', padding: 4 }}>Source</th>
                <th style={{ textAlign: 'left', padding: 4 }}>Time</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f, i) => (
                <tr key={i} style={{ borderBottom: '1px solid #222' }}>
                  <td style={{ padding: 4 }}>{f}</td>
                  <td style={{ padding: 4 }}>passive</td>
                  <td style={{ padding: 4 }}>{new Date().toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scan History placeholder */}
      <div style={{ border: '1px solid #333', borderRadius: 8, padding: 16 }}>
        <h3>Scan History</h3>
        <div style={{ color: '#888', fontSize: 12 }}>No previous scans</div>
      </div>
    </div>
  )
}
