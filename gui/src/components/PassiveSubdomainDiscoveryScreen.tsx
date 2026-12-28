import { useEffect, useState, useCallback, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'

interface Setting {
  id: string
  display_name: string
  description: string
  control_type: string
  default_value: any
  validation_rules: Record<string, any>
  category: string
  group: string
  unit: string | null
}

interface Provider {
  id: string
  name: string
  description: string
  requires_api: boolean
}

type ScanStatus = 'ready' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

interface Finding {
  subdomain: string
  source: string
  time: string
}

interface PassiveSubdomainDiscoveryScreenProps {
  onFeedTo?: (capabilityId: string, findings: Finding[]) => void
  embedded?: boolean
  onFinding?: (finding: any) => void
  onStatusChange?: (status: string) => void
  onRefresh?: () => void
}

export function PassiveSubdomainDiscoveryScreen({
  onFeedTo, embedded = false, onFinding, onStatusChange, onRefresh,
}: PassiveSubdomainDiscoveryScreenProps = {}) {
  const navigate = useNavigate()
  const [settings, setSettings] = useState<Setting[]>([])
  const [providers, setProviders] = useState<Provider[]>([])
  const [values, setValues] = useState<Record<string, any>>({})
  const [status, setStatus] = useState<ScanStatus>('ready')
  const [findings, setFindings] = useState<Finding[]>([])
  const [logs, setLogs] = useState<string[]>([])
  const [stats, setStats] = useState({ elapsed: '0s', speed: '0/s', total: 0, processed: 0 })
  const [target, setTarget] = useState('')
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [scopeTargets, setScopeTargets] = useState<string[]>([])
  const [scopeLoading, setScopeLoading] = useState(false)
  useEffect(() => {
    if (activeProgramId == null) { setScopeTargets([]); return }
    setScopeLoading(true)
    fetch(`/api/gui/programs/${activeProgramId}/scope`)
      .then(r => r.json())
      .then(res => {
        const rules = res?.rules ?? res?.result?.rules ?? []
        const vals = (Array.isArray(rules) ? rules : [])
          .filter((r: any) => String(r?.kind || 'allow').toLowerCase() === 'allow')
          .filter((r: any) => { const t = String(r?.target_type || 'domain').toLowerCase(); return t === 'domain' || t === '' })
          .map((r: any) => r.value).filter(Boolean)
        setScopeTargets(Array.from(new Set(vals)))
      })
      .catch(() => setScopeTargets([]))
      .finally(() => setScopeLoading(false))
  }, [activeProgramId])
  const [loading, setLoading] = useState(true)
  const [selectedProviders, setSelectedProviders] = useState<string[]>([])
  const [providerKeys, setProviderKeys] = useState<Record<string, string>>({})
  const [savingSettings, setSavingSettings] = useState(false)
  const [saveStatus, setSaveStatus] = useState('')
  const [history, setHistory] = useState<any[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [runDetails, setRunDetails] = useState<any>(null)
  const [runDetailsLoading, setRunDetailsLoading] = useState(false)
  const [runDetailsError, setRunDetailsError] = useState('')
  const [lastRun, setLastRun] = useState<any>(null)
  const [artifacts, setArtifacts] = useState<{ raw_output_path?: string; export_path?: string; surface_updated?: boolean; run_id?: string }>({})
  const [activeTab, setActiveTab] = useState<'configuration' | 'execution' | 'findings' | 'history'>('execution')

  const abortRef = useRef<AbortController | null>(null)
  const findingsBufferRef = useRef<Finding[]>([])

  const loadHistory = useCallback(() => {
    setHistoryLoading(true)
    fetch('/api/gui/recon/passive-subdomain/history')
      .then(r => r.json())
      .then(res => setHistory(res.runs || []))
      .catch(() => setHistory([]))
      .finally(() => setHistoryLoading(false))
  }, [])

  const loadLatestRun = useCallback(async () => {
    try {
      const cached = sessionStorage.getItem(`passiveFindings:${activeProgramId ?? 'default'}`)
      if (cached) {
        const parsed = JSON.parse(cached)
        if (Array.isArray(parsed) && parsed.length) {
          setFindings(parsed)
          setStatus('completed')
        }
      }
    } catch { /* ignore cache errors */ }
    try {
      const res = await fetch('/api/gui/recon/passive-subdomain/history')
      const data = await res.json()
      const runs = Array.isArray(data.runs) ? data.runs : []
      setHistory(runs)
      const completed = runs
        .filter((r: any) => r && (r.status === 'completed' || r.status === 'done'))
        .sort((a: any, b: any) => Number(b?.id || 0) - Number(a?.id || 0))
      if (!completed.length) { setLastRun(null); return }
      const latest: any = completed[0]
      setLastRun(latest)
      if (!latest.run_id) return
      const dr = await fetch(`/api/gui/recon/runs/details?run_id=${encodeURIComponent(latest.run_id)}`)
      const dd = await dr.json()
      const raw = Array.isArray(dd.findings) ? dd.findings : []
      const mapped: Finding[] = raw.map((f: any) => {
        const sub = f?.subdomain || f?.value || f?.asset_value || ''
        return {
          subdomain: String(sub || ''),
          source: f?.source || f?.subdomain_source || 'passive',
          time: f?.time || f?.timestamp || latest.started_at || '',
        }
      }).filter((f: Finding) => f.subdomain)
      setFindings(mapped)
      setStatus('completed')
      try { sessionStorage.setItem(`passiveFindings:${activeProgramId ?? 'default'}`, JSON.stringify(mapped)) } catch { /* ignore */ }
    } catch {
      // Keep the page usable even if history cannot be loaded.
    }
  }, [])

  useEffect(() => {
    onStatusChange?.(status)
  }, [status, onStatusChange])

  const fetchRunDetails = async (runId: string) => {
    setRunDetailsLoading(true)
    setRunDetailsError('')
    try {
      const res = await fetch(`/api/gui/recon/passive-subdomain/run-details?run_id=${encodeURIComponent(runId)}`)
      const data = await res.json()
      if (data.status === "ok") {
        setRunDetails(data)
      } else {
        setRunDetailsError(data.error || "failed to load run details")
      }
    } catch (e: any) {
      setRunDetailsError(e.message || "network error")
    } finally {
      setRunDetailsLoading(false)
    }
  }
  const startTimeRef = useRef<number>(0)
  const processedRef = useRef<number>(0)

  useEffect(() => {
    if (Array.isArray(values.sources)) setSelectedProviders(values.sources)
  }, [values.sources])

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
        const saved = res.saved_values || {}
        setValues({ ...defaults, ...saved })
        if (saved.provider_config_file) {
          setValues(prev => ({ ...prev, provider_config_file: saved.provider_config_file }))
        }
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

  const handleSaveSettings = async () => {
    setSavingSettings(true)
    setSaveStatus('')
    try {
      const res = await fetch('/api/gui/recon/passive-subdomain/settings/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ settings: values, provider_keys: providerKeys }),
      })
      const data = await res.json()
      if (data.status === 'ok') {
        setSaveStatus('Settings saved.')
        if (data.provider_config_file) {
          setValues(prev => ({ ...prev, provider_config_file: data.provider_config_file }))
        }
        setProviderKeys({})
      } else {
        setSaveStatus(data.error || 'Save failed')
      }
    } catch (e: any) {
      setSaveStatus(e?.message || 'Save failed')
    } finally {
      setSavingSettings(false)
    }
  }

  const addLog = useCallback((line: string) => {
    setLogs(prev => [...prev, line])
  }, [])

  const handleRun = useCallback(async () => {
    const effectiveTarget = target || values.target_domain || ''
    if (!effectiveTarget && !values.target_list_file) return
    setStatus('running')
    setFindings([])
    setLogs([])
    setStats({ elapsed: '0s', speed: '0/s', total: 0, processed: 0 })
    processedRef.current = 0
    findingsBufferRef.current = []
    startTimeRef.current = Date.now()

    const ts = new Date().toISOString()
    addLog(`[${ts}] Starting Passive Subdomain Discovery for ${effectiveTarget || 'target list file'}`)

    const abort = new AbortController()
    abortRef.current = abort

    try {
      // Auto-save settings so provider selections and keys are persisted
      // before the scan runs, without requiring a separate Save click.
      let savedValues = { ...values }
      try {
        const saveRes = await fetch('/api/gui/recon/passive-subdomain/settings/save', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ settings: values, provider_keys: providerKeys }),
        })
        const saveData = await saveRes.json()
        if (saveData.status === 'ok') {
          if (saveData.provider_config_file) {
            savedValues = { ...values, provider_config_file: saveData.provider_config_file }
            setValues(savedValues)
          }
          setProviderKeys({})
          addLog(`[${new Date().toISOString()}] Settings auto-saved.`)
        } else {
          addLog(`[${new Date().toISOString()}] Settings save warning: ${saveData.error || 'unknown'}`)
        }
      } catch (e: any) {
        addLog(`[${new Date().toISOString()}] Settings auto-save failed: ${e?.message || e}`)
      }

      const response = await fetch('/api/gui/recon/passive-subdomain/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: effectiveTarget, settings: savedValues }),
        signal: abort.signal,
      })

      if (!response.ok) {
        let errText = ''
        try { errText = await response.text() } catch { errText = `HTTP ${response.status}` }
        addLog(`[${new Date().toISOString()}] Error: ${errText || `HTTP ${response.status}`}`)
        setStatus('failed')
        return
      }

      const reader = response.body?.getReader()
      if (!reader) {
        addLog(`[${new Date().toISOString()}] No response stream`)
        setStatus('failed')
        return
      }

      const decoder = new TextDecoder()
      let buffer = ''
      let currentEvent = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break

        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop() || ''

        for (const line of lines) {
          if (line.startsWith('event:')) {
            currentEvent = line.slice(6).trim()
          } else if (line.startsWith('data:')) {
            const dataStr = line.slice(5).trim()
            if (!dataStr) continue
            try {
              const data = JSON.parse(dataStr)
              const now = new Date().toISOString()

              if (currentEvent === 'finding') {
                const finding: Finding = {
                  subdomain: data.subdomain || '',
                  source: data.source || 'passive',
                  time: data.time || now,
                }
                findingsBufferRef.current.push(finding)
                if (finding.subdomain) {
                  onFinding?.({
                    value: finding.subdomain, kind: 'subdomain', target: finding.subdomain,
                    source: finding.source, confidence: 0.75, time: finding.time,
                    details: {
                      host: finding.subdomain,
                      domain: effectiveTarget || values.target_domain || '',
                      source: finding.source, engine: values.discovery_engine || 'subfinder',
                    },
                  })
                }
                if (savedValues.stream_findings !== false) {
                  setFindings(prev => [...prev, finding])
                }
                processedRef.current += 1
                const elapsed = (Date.now() - startTimeRef.current) / 1000
                const speed = elapsed > 0 ? (processedRef.current / elapsed).toFixed(1) : '0'
                setStats({
                  elapsed: `${elapsed.toFixed(1)}s`,
                  speed: `${speed}/s`,
                  total: processedRef.current,
                  processed: processedRef.current,
                })
              } else if (currentEvent === 'log') {
                addLog(`[${now}] ${data.line || data.message || ''}`)
              } else if (currentEvent === 'completed') {
                if (savedValues.stream_findings === false) {
                  setFindings(findingsBufferRef.current)
                }
                addLog(`[${now}] Scan completed. Found ${data.count ?? processedRef.current} subdomains.`)
                if (data.raw_output_path) addLog(`[${now}] Raw output saved: ${data.raw_output_path}`)
                if (data.export_path) addLog(`[${now}] Auto-export saved: ${data.export_path}`)
                if (data.surface_updated) addLog(`[${now}] Attack surface graph updated.`)
                setArtifacts({
                  raw_output_path: data.raw_output_path,
                  export_path: data.export_path,
                  surface_updated: data.surface_updated,
                  run_id: data.run_id,
                })
                setStatus('completed')
                loadLatestRun()
              } else if (currentEvent === 'error') {
                addLog(`[${now}] Error: ${data.error || 'Unknown error'}`)
                setStatus('failed')
              }
            } catch (e) {
              // ignore parse errors for partial chunks
            }
          }
        }
      }

      if (status === 'running') {
        setStatus('completed')
      }
    } catch (e: any) {
      if (e?.name === 'AbortError') {
        addLog(`[${new Date().toISOString()}] Scan cancelled by user.`)
        setStatus('cancelled')
      } else {
        addLog(`[${new Date().toISOString()}] Error: ${e?.message || e}`)
        setStatus('failed')
      }
    } finally {
      abortRef.current = null
      onRefresh?.()
    }
  }, [target, values, providerKeys, addLog, onFinding, onRefresh])

  const handleCancel = () => {
    abortRef.current?.abort()
    setStatus('cancelled')
  }

  const renderControl = (s: Setting) => {
    const val = values[s.id]
    const baseStyle = { width: '100%' }
    switch (s.control_type) {
      case 'checkbox':
        return <input type="checkbox" checked={!!val} onChange={e => handleValueChange(s.id, e.target.checked)} />
      case 'slider':
        return (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input type="range" min={s.validation_rules?.min ?? 0} max={s.validation_rules?.max ?? 100} step={s.validation_rules?.step ?? 1} value={val ?? 0} onChange={e => handleValueChange(s.id, Number(e.target.value))} style={{ flex: 1 }} />
            <span style={{ fontSize: 12, minWidth: 40 }}>{val ?? 0}{s.unit ? ` ${s.unit}` : ''}</span>
          </div>
        )
      case 'number':
        return (
          <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
            <input type="number" min={s.validation_rules?.min} max={s.validation_rules?.max} value={val ?? ''} onChange={e => handleValueChange(s.id, Number(e.target.value))} style={baseStyle} />
            {s.unit && <span style={{ fontSize: 11, color: '#888' }}>{s.unit}</span>}
          </div>
        )
      case 'multiselect':
        return (
          <select multiple value={val || []} onChange={e => handleValueChange(s.id, Array.from(e.target.selectedOptions, o => o.value))} style={{ minHeight: 60, width: '100%' }}>
            {providers.map(p => <option key={p.id} value={p.id}>{p.name}{p.requires_api ? ' (API)' : ''}</option>)}
          </select>
        )
      case 'text':
        return <input type="text" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={baseStyle} />
      case 'password':
        return <input type="password" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={baseStyle} />
      case 'dropdown':
        return <select value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={baseStyle}>
          {(s.validation_rules?.options || []).map((o: string) => <option key={o} value={o}>{o}</option>)}
        </select>
      case 'textarea':
        return <textarea value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={{ ...baseStyle, minHeight: 60 }} />
      case 'file':
        return <input type="text" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} placeholder="File path..." style={baseStyle} />
      default:
        return <input type="text" value={val ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={baseStyle} />
    }
  }

  useEffect(() => {
    loadLatestRun()
  }, [loadLatestRun])

  if (loading) return <div style={{ padding: 12 }}>Loading capability settings...</div>

  const engineSettings = settings.filter(s => s.group === 'engine')
  const platformSettings = settings.filter(s => s.group === 'platform')

  const engineCategories = [...new Set(engineSettings.map(s => s.category))]
  const platformCategories = [...new Set(platformSettings.map(s => s.category))]

  return (
    <div className="recon-passive" style={{ padding: embedded ? 0 : 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      {!embedded && (
        <PageHeader title="Passive Subdomain Discovery" description="Discover subdomains using passive sources. No active probing is performed. Powered by passive intelligence gathering." />
      )}

      <div className="recon-tabs" style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
        <button type="button" className={activeTab === 'configuration' ? 'active' : ''} onClick={() => setActiveTab('configuration')}>Configuration</button>
        <button type="button" className={activeTab === 'execution' ? 'active' : ''} onClick={() => setActiveTab('execution')}>Execution</button>
        <button type="button" className={activeTab === 'findings' ? 'active' : ''} onClick={() => setActiveTab('findings')}>Findings ({findings.length})</button>
        <button type="button" className={activeTab === 'history' ? 'active' : ''} onClick={() => setActiveTab('history')}>Scan History</button>
      </div>
      <div className="recon-tab-panel">
      {activeTab === 'configuration' && (<>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {/* Target */}
          <div className="panel">
            <div className="panel-h">Target</div>
            <div className="panel-b">
              {(activeProgramId != null) && (
                <div style={{ marginBottom: 8 }}>
                  <label style={{ fontSize: 12, color: '#888', display: 'block', marginBottom: 4 }}>Preconfigured targets from project</label>
                  {scopeLoading ? (
                    <div style={{ fontSize: 12, color: '#888' }}>Loading targets...</div>
                  ) : scopeTargets.length === 0 ? (
                    <div style={{ fontSize: 12, color: '#888' }}>No preconfigured targets. Enter a target manually.</div>
                  ) : (
                    <select value="" onChange={e => { if (e.target.value) setTarget(e.target.value) }} style={{ width: '100%', padding: 4 }}>
                      <option value="">Select a configured domain/URL...</option>
                      {scopeTargets.map((t, i) => <option key={i} value={t}>{t}</option>)}
                    </select>
                  )}
                </div>
              )}
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input type="text" placeholder="example.com" value={target} onChange={e => setTarget(e.target.value)} style={{ flex: 1, padding: 4 }} />
              </div>
              <div style={{ marginTop: 8, fontSize: 12, color: '#888' }}>
                Enter a single domain or pick a preconfigured target above. Use the target list file option below for multiple domains.
              </div>
            </div>
          </div>

          {/* Engine Settings */}
          <div className="panel">
            <div className="panel-h">Discovery Settings</div>
            <div className="panel-b">
              <p style={{ color: '#888', fontSize: 12, margin: '0 0 12px 0' }}>Settings that control how the discovery engine operates.</p>
              {engineCategories.map(cat => (
                <div key={cat} style={{ marginBottom: 16 }}>
                  <div className="section-title">{cat}</div>
                  {engineSettings.filter(s => s.category === cat).map(s => (
                    <div key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 10 }}>
                      <label style={{ flex: 1, fontSize: 13 }}>{s.display_name}</label>
                      <div style={{ width: 220 }}>{renderControl(s)}</div>
                      <span style={{ fontSize: 11, color: '#666', width: 240 }}>{s.description}</span>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </div>

          {/* Provider Management */}
          <div className="panel">
            <div className="panel-h">Provider Management</div>
            <div className="panel-b">
              <p style={{ color: '#888', fontSize: 12, margin: '0 0 12px 0' }}>Configure API providers for enhanced discovery. Providers requiring API keys must be configured in the provider config file.</p>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))', gap: 8 }}>
                {providers.map(p => (
                  <div key={p.id} className="panel" style={{ padding: 8, fontSize: 12, background: selectedProviders.includes(p.id) ? '#1a2a3a' : 'transparent' }}>
                    <div style={{ fontWeight: 'bold', display: 'flex', justifyContent: 'space-between' }}>
                      <span>{p.name}</span>
                      <input type="checkbox" checked={selectedProviders.includes(p.id)} onChange={e => {
                        const next = e.target.checked
                          ? [...selectedProviders, p.id]
                          : selectedProviders.filter(x => x !== p.id)
                        setSelectedProviders(next)
                        handleValueChange('sources', next)
                      }} />
                    </div>
                    <div style={{ color: '#888', fontSize: 11 }}>{p.description}</div>
                    {p.requires_api && (
                      <div style={{ marginTop: 4 }}>
                        <input
                          type="password"
                          placeholder="API key"
                          value={providerKeys[p.id] || ''}
                          onChange={e => setProviderKeys(prev => ({ ...prev, [p.id]: e.target.value }))}
                          style={{ width: '100%', padding: 2, fontSize: 11 }}
                        />
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Platform Settings */}
          <div className="panel">
            <div className="panel-h">Platform Settings</div>
            <div className="panel-b">
              <p style={{ color: '#888', fontSize: 12, margin: '0 0 12px 0' }}>Settings that control how Enumerator handles results and output.</p>
              {platformCategories.map(cat => (
                <div key={cat} style={{ marginBottom: 16 }}>
                  <div className="section-title">{cat}</div>
                  {platformSettings.filter(s => s.category === cat).map(s => (
                    <div key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 10 }}>
                      <label style={{ flex: 1, fontSize: 13 }}>{s.display_name}</label>
                      <div style={{ width: 220 }}>{renderControl(s)}</div>
                      <span style={{ fontSize: 11, color: '#666', width: 240 }}>{s.description}</span>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </div>

          {/* Action Buttons */}
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button onClick={() => { setValues({}); const d: Record<string, any> = {}; settings.forEach(s => { d[s.id] = s.default_value }); setValues(d) }} style={{ padding: '4px 12px' }}>Reset to Defaults</button>
            <button onClick={handleSaveSettings} disabled={savingSettings} style={{ padding: '4px 16px', background: '#4a9eff', color: '#fff', border: 'none', borderRadius: 4, cursor: 'pointer' }}>
              {savingSettings ? 'Saving...' : 'Save Settings'}
            </button>
            {saveStatus && <span style={{ fontSize: 11, color: '#888', alignSelf: 'center' }}>{saveStatus}</span>}
          </div>
        </div>
      </>)}

      {activeTab === 'execution' && (<>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {lastRun && (
            <div className="panel" style={{ background: '#1a2a1a', borderColor: '#2a4a2a' }}>
              <div className="panel-b" style={{ fontSize: 12, color: '#9f9', display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
                <span>Previously scanned: run #{lastRun.id} — {lastRun.result_count ?? findings.length} finding(s), status {lastRun.status}, started {lastRun.started_at}.</span>
                <span style={{ color: '#888' }}>Findings loaded. Start a new scan to re-run.</span>
              </div>
            </div>
          )}
          {/* Status Bar */}
          <div className="panel">
            <div className="panel-h">
              <span>Execution Control</span>
              <span style={{ display: 'flex', gap: 8 }}>
                {status !== 'running' && <button onClick={handleRun} disabled={!target && !values.target_domain && !values.target_list_file} style={{ padding: '2px 10px', fontSize: 11 }}>Start</button>}
              {status === 'failed' && <span style={{ fontSize: 11, color: '#f66', marginLeft: 8 }}>Scan failed — see Live Output below.</span>}
                {status === 'running' && <button onClick={handleCancel} style={{ padding: '2px 10px', fontSize: 11 }}>Cancel</button>}
              </span>
            </div>
            <div className="panel-b">
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 8, fontSize: 12 }}>
                <div><span style={{ color: '#888' }}>Status:</span> <span style={{ fontWeight: 'bold', color: status === 'running' ? '#0f0' : status === 'failed' ? '#f44' : '#fff' }}>{status}</span></div>
                <div><span style={{ color: '#888' }}>Target:</span> {target || '-'}</div>
                <div><span style={{ color: '#888' }}>Found:</span> {findings.length}</div>
                <div><span style={{ color: '#888' }}>Elapsed:</span> {stats.elapsed}</div>
                <div><span style={{ color: '#888' }}>Speed:</span> {stats.speed}</div>
              </div>
            </div>
          </div>

          {/* Live Output */}
          <div className="panel">
            <div className="panel-h">Live Output</div>
            <div className="panel-b">
              <div style={{ background: '#0a0a0a', color: '#0f0', fontFamily: 'monospace', fontSize: 12, height: 200, overflow: 'auto', padding: 8, borderRadius: 4, border: '1px solid #222' }}>
                {logs.length === 0 ? <div style={{ color: '#555' }}>No output yet. Start a scan to see live results.</div> : logs.map((l, i) => <div key={i} style={{ whiteSpace: 'pre-wrap' }}>{l}</div>)}
              </div>
            </div>
          </div>

          {/* Progress */}
          <div className="panel">
            <div className="panel-h">Progress</div>
            <div className="panel-b">
              <div style={{ background: '#222', borderRadius: 4, height: 8, overflow: 'hidden' }}>
                <div style={{ background: '#4a9eff', height: '100%', width: `${stats.total > 0 ? (stats.processed / stats.total) * 100 : 0}%`, transition: 'width 0.3s' }} />
              </div>
              <div style={{ fontSize: 11, color: '#888', marginTop: 4 }}>
                {stats.processed} / {stats.total} processed
              </div>
            </div>
          </div>

          {/* Saved artifacts */}
          {(artifacts.raw_output_path || artifacts.export_path || artifacts.surface_updated) && (
            <div className="panel">
              <div className="panel-h">Saved Artifacts</div>
              <div className="panel-b">
                <div style={{ fontSize: 12, color: '#ccc', display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {artifacts.run_id && <div>Run ID: {artifacts.run_id}</div>}
                  {artifacts.raw_output_path && <div>Raw output: {artifacts.raw_output_path}</div>}
                  {artifacts.export_path && <div>Export: {artifacts.export_path}</div>}
                  {artifacts.surface_updated && <div>Attack surface graph updated.</div>}
                </div>
              </div>
            </div>
          )}
        </div>
      </>)}

      {activeTab === 'findings' && (<>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="panel">
            <div className="panel-h">
              <span>Discovered Subdomains ({findings.length})</span>
              <span style={{ display: 'flex', gap: 8 }}>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => {
                  const blob = new Blob([JSON.stringify(findings, null, 2)], { type: 'application/json' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url; a.download = 'subdomains.json'; a.click()
                  URL.revokeObjectURL(url)
                }}>Export JSON</button>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => {
                  const csv = 'subdomain,source,time\n' + findings.map(f => `${f.subdomain},${f.source},${f.time}`).join('\n')
                  const blob = new Blob([csv], { type: 'text/csv' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url; a.download = 'subdomains.csv'; a.click()
                  URL.revokeObjectURL(url)
                }}>Export CSV</button>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => {
                  navigator.clipboard.writeText(findings.map(f => f.subdomain).join('\n'))
                }}>Copy All</button>
              </span>
            </div>
            <div className="panel-b">
              <div style={{ maxHeight: 400, overflow: 'auto' }}>
                <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #444', position: 'sticky', top: 0, background: '#1a1a1a' }}>
                      <th style={{ textAlign: 'left', padding: 6 }}>Subdomain</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Source</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.length === 0 ? (
                      <tr><td colSpan={3} style={{ padding: 12, textAlign: 'center', color: '#555' }}>No findings yet. Run a scan to discover subdomains.</td></tr>
                    ) : findings.map((f, i) => (
                      <tr key={i} style={{ borderBottom: '1px solid #222' }}>
                        <td style={{ padding: 6, fontFamily: 'monospace' }}>{f.subdomain}</td>
                        <td style={{ padding: 6, color: '#888' }}>{f.source}</td>
                        <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{f.time}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Feed To */}
          <div className="panel">
            <div className="panel-h">Feed To</div>
            <div className="panel-b">
              <p style={{ color: '#888', fontSize: 12, margin: '0 0 12px 0' }}>Pass discovered subdomains to the next capability for further analysis.</p>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button style={{ padding: '6px 12px', fontSize: 12 }} onClick={() => {
                const subs = findings.map(f => f.subdomain)
                if (onFeedTo) onFeedTo('active-dns-discovery', findings)
                else { sessionStorage.setItem('fedSubdomains:active-dns-discovery', JSON.stringify(findings)); navigate('/recon?feed=active-dns-discovery') }
                addLog(`[${new Date().toISOString()}] Fed ${subs.length} subdomains to Active DNS Discovery.`)
              }}>Active DNS Discovery</button>
              <button style={{ padding: '6px 12px', fontSize: 12 }} onClick={() => {
                if (onFeedTo) onFeedTo('dns-validation', findings)
                else { sessionStorage.setItem('fedSubdomains:dns-validation', JSON.stringify(findings)); navigate('/recon?feed=dns-validation') }
                addLog(`[${new Date().toISOString()}] Fed ${findings.length} subdomains to DNS Validation.`)
              }}>DNS Validation</button>
              <button style={{ padding: '6px 12px', fontSize: 12 }} onClick={() => {
                if (onFeedTo) onFeedTo('http-discovery', findings)
                else { sessionStorage.setItem('fedSubdomains:http-discovery', JSON.stringify(findings)); navigate('/recon?feed=http-discovery') }
                addLog(`[${new Date().toISOString()}] Fed ${findings.length} subdomains to HTTP Service Discovery.`)
              }}>HTTP Service Discovery</button>
              <button style={{ padding: '6px 12px', fontSize: 12 }} onClick={async () => {
                try {
                  const res = await fetch('/api/gui/recon/passive-subdomain/export', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ findings, format: values.export_format || 'json' }),
                  })
                  const data = await res.json()
                  if (data.path) addLog(`[${new Date().toISOString()}] Exported to file: ${data.path}`)
                  else addLog(`[${new Date().toISOString()}] Export failed: ${data.error || 'unknown'}`)
                } catch (e: any) {
                  addLog(`[${new Date().toISOString()}] Export failed: ${e?.message || e}`)
                }
              }}>Export to File</button>
            </div>
            </div>
          </div>
        </div>
      </>)}

      {activeTab === 'history' && (<>
        <div>
          <div style={{ marginBottom: 8 }}>
            <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={loadHistory}>Refresh</button>
          </div>

          {historyLoading ? (
            <div style={{ color: '#888', fontSize: 12 }}>Loading...</div>
          ) : history.length === 0 ? (
            <div style={{ color: '#888', fontSize: 12 }}>No previous scans recorded.</div>
          ) : (
            <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #444' }}>
                  <th style={{ textAlign: 'left', padding: 6 }}>ID</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Query</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Status</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Found</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Started</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {history.map((r: any) => (
                  <tr key={r.id} style={{ borderBottom: '1px solid #222' }}>
                    <td style={{ padding: 6 }}>{r.id}</td>
                    <td style={{ padding: 6, fontFamily: 'monospace' }}>{r.query}</td>
                    <td style={{ padding: 6 }}>{r.status}</td>
                    <td style={{ padding: 6 }}>{r.result_count}</td>
                    <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{r.started_at}</td>
                    <td style={{ padding: 6 }}>
                      {r.run_id ? (
                        <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => fetchRunDetails(r.run_id)}>
                          View Logs
                        </button>
                      ) : (
                        <span style={{ color: '#555', fontSize: 11 }}>no logs</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {runDetailsLoading && (
            <div style={{ color: '#888', fontSize: 12, marginTop: 12 }}>Loading run details...</div>
          )}
          {runDetailsError && (
            <div style={{ color: '#f66', fontSize: 12, marginTop: 12 }}>{runDetailsError}</div>
          )}
          {runDetails && (
            <div className="panel" style={{ marginTop: 12 }}>
              <div className="panel-h">
                <span>Run Details: {runDetails.run_id}</span>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setRunDetails(null)}>Close</button>
              </div>
              <div className="panel-b">
              {runDetails.raw_output_path && (
                <div style={{ fontSize: 11, color: '#888', marginBottom: 8 }}>
                  Raw output: <span style={{ fontFamily: 'monospace' }}>{runDetails.raw_output_path}</span>
                </div>
              )}
              {runDetails.raw_output && (
                <details style={{ marginBottom: 8 }}>
                  <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Raw Output ({runDetails.raw_output.split('\n').length} lines)</summary>
                  <pre style={{ maxHeight: 200, overflow: 'auto', background: '#111', padding: 8, fontSize: 10, borderRadius: 4, marginTop: 4 }}>
                    {runDetails.raw_output}
                  </pre>
                </details>
              )}
              <details open>
                <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Engine Logs ({runDetails.logs?.length || 0})</summary>
                <div style={{ maxHeight: 200, overflow: 'auto', background: '#111', padding: 8, borderRadius: 4, marginTop: 4, fontFamily: 'monospace', fontSize: 10 }}>
                  {(runDetails.logs || []).map((l: string, i: number) => (
                    <div key={i}>{l}</div>
                  ))}
                  {(runDetails.logs || []).length === 0 && (
                    <div style={{ color: '#555' }}>No engine logs saved for this run.</div>
                  )}
                </div>
              </details>
            </div>
            </div>
          )}
        </div>
      </>)}
      </div>
    </div>
  )
}