import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useReconVisible } from './ReconVisibility'
import { useAppStore } from '../store/appStore'
import type { ReconCapability, ReconFinding } from './reconWorkspaceModel'
export type { ReconCapability, ReconEngineInfo, ReconFinding, ReconSetting } from './reconWorkspaceModel'

type RunStatus = 'ready' | 'running' | 'completed' | 'cancelled' | 'failed'

interface Props {
  capability: ReconCapability
  savedValues: Record<string, any>
  fedTargets: string[]
  feedNonce: number
  capabilities: ReconCapability[]
  onFeedTo: (capId: string, values: string[]) => void
  onSettingsSaved?: (capId: string, values: Record<string, any>) => void
  embedded?: boolean
  onFinding?: (finding: ReconFinding) => void
  onStatusChange?: (status: RunStatus) => void
  onRefresh?: () => void
}

interface ReconRun {
  id: number
  kind: string
  query: string
  status: string
  result_count: number
  started_at: string
  finished_at?: string | null
  duration_seconds?: number | null
  run_id?: string
  error?: string
}

function download(name: string, content: string, type: string) {
  const blob = new Blob([content], { type })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

export function ReconCapabilityScreen({
  capability, savedValues, fedTargets, feedNonce, capabilities, onFeedTo, onSettingsSaved,
  embedded = false, onFinding, onStatusChange, onRefresh,
}: Props) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const programQS = activeProgramId != null ? `?program_id=${activeProgramId}` : ''
  const programParam = activeProgramId != null ? { program_id: activeProgramId } : {}

  const [values, setValues] = useState<Record<string, any>>({})
  const [targetsText, setTargetsText] = useState('')
  const [status, setStatus] = useState<RunStatus>('ready')
  const [findings, setFindings] = useState<ReconFinding[]>([])
  const [logs, setLogs] = useState<string[]>([])
  const [elapsed, setElapsed] = useState(0)
  const [rate, setRate] = useState('0/s')
  const [search, setSearch] = useState('')
  const [kindFilter, setKindFilter] = useState('all')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [feedTarget, setFeedTarget] = useState('')
  const [saving, setSaving] = useState(false)
  const [savedMsg, setSavedMsg] = useState('')
  const [history, setHistory] = useState<ReconRun[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [runDetails, setRunDetails] = useState<any>(null)
  const [detailsLoading, setDetailsLoading] = useState(false)
  const [compareIds, setCompareIds] = useState<number[]>([])
  const [compareResult, setCompareResult] = useState<any>(null)
  const [artifacts, setArtifacts] = useState<any>(null)
  const [activeTab, setActiveTab] = useState<'configuration' | 'execution' | 'findings' | 'history'>('execution')
  const [lastRun, setLastRun] = useState<ReconRun | null>(null)

  const abortRef = useRef<AbortController | null>(null)
  const startTimeRef = useRef(0)
  const findingsRef = useRef<ReconFinding[]>([])
  const timerRef = useRef<number | null>(null)

  const defaults = useMemo(() => {
    const d: Record<string, any> = {}
    for (const s of capability.settings) d[s.id] = s.default_value
    return { ...d, ...(savedValues || {}) }
  }, [capability, savedValues])

  useEffect(() => {
    setValues(defaults)
    setStatus('ready')
    setFindings([])
    setLogs([])
    setElapsed(0)
    setRate('0/s')
    setSearch('')
    setKindFilter('all')
    setSelected(new Set())
    setArtifacts(null)
    setRunDetails(null)
    setCompareResult(null)
    setCompareIds([])
    findingsRef.current = []
  }, [capability.id]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    setValues(defaults)
  }, [defaults])

  useEffect(() => {
    onStatusChange?.(status)
  }, [status, onStatusChange])

  useEffect(() => {
    if (fedTargets.length) {
      setTargetsText(fedTargets.join('\n'))
    }
  }, [fedTargets, feedNonce])

  const visible = useReconVisible()

  useEffect(() => {
    if (!visible) {
      if (timerRef.current != null) {
        window.clearInterval(timerRef.current)
        timerRef.current = null
      }
      return
    }
    if (status === 'running' && timerRef.current == null && startTimeRef.current) {
      timerRef.current = window.setInterval(() => {
        const secs = (Date.now() - startTimeRef.current) / 1000
        setElapsed(secs)
        const count = findingsRef.current.length
        setRate(secs > 0 ? `${(count / secs).toFixed(1)}/s` : '0/s')
      }, 400)
    }
  }, [visible, status])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
      if (timerRef.current != null) window.clearInterval(timerRef.current)
    }
  }, [])

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true)
    try {
      const res = await fetch(`/api/gui/recon/capabilities/${capability.id}/history${programQS}`)
      const data = await res.json()
      setHistory(Array.isArray(data.runs) ? data.runs : [])
    } catch {
      setHistory([])
    } finally {
      setHistoryLoading(false)
    }
  }, [capability.id, programQS])

  const clearHistory = useCallback(async () => {
    try {
      const res = await fetch(`/api/gui/recon/capabilities/${capability.id}/history${programQS}`)
      const data = await res.json()
      const runs = Array.isArray(data.runs) ? data.runs : []
      await Promise.all(runs.map((r: any) => fetch(`/api/gui/recon/history/${r.id}`, { method: 'DELETE' })))
      setHistory([])
      setLastRun(null)
      setFindings([])
      findingsRef.current = []
      setStatus('ready')
      try { sessionStorage.removeItem(`reconFindings:${activeProgramId ?? 'default'}:${capability.id}`) } catch { /* ignore */ }
      onRefresh?.()
    } catch { /* ignore */ }
  }, [capability.id, programQS, onRefresh])

  const loadLatestRun = useCallback(async () => {
    // Show cached findings immediately to avoid a fetch on every mount.
    try {
      const cached = sessionStorage.getItem(`reconFindings:${activeProgramId ?? 'default'}:${capability.id}`)
      if (cached) {
        const parsed = JSON.parse(cached)
        if (Array.isArray(parsed) && parsed.length) {
          setFindings(parsed)
          findingsRef.current = parsed
          setStatus('completed')
        }
      }
    } catch { /* ignore cache errors */ }
    try {
      const res = await fetch(`/api/gui/recon/capabilities/${capability.id}/history${programQS}`)
      const data = await res.json()
      const runs = Array.isArray(data.runs) ? data.runs : []
      setHistory(runs)
      const completed = runs
        .filter((r: any) => r && (r.status === 'completed' || r.status === 'done'))
        .sort((a: any, b: any) => Number(b?.id || 0) - Number(a?.id || 0))
      if (!completed.length) {
        // Fall back to backend-persisted last_run metadata on the capability.
        const lr = (capability as any).last_run
        if (lr && (lr.status === 'completed' || lr.status === 'done')) {
          setLastRun(lr)
        } else {
          setLastRun(null)
        }
        return
      }
      const latest: any = completed[0]
      setLastRun(latest)
      if (!latest.run_id) return
      const dr = await fetch(`/api/gui/recon/runs/details?run_id=${encodeURIComponent(latest.run_id)}${activeProgramId != null ? `&program_id=${activeProgramId}` : ''}`)
      const dd = await dr.json()
      const raw = Array.isArray(dd.findings) ? dd.findings : []
      const mapped: ReconFinding[] = raw.map((f: any, i: number) => ({
        id: f?.id || `${latest.id}-${i}`,
        value: f?.value ?? '',
        kind: f?.kind || f?.type || 'asset',
        type: f?.type || f?.kind || 'asset',
        target: f?.target || '',
        source: f?.source || capability.id,
        confidence: f?.confidence,
        time: f?.time || latest.started_at || '',
        summary: f?.summary || '',
        details: (f?.details && typeof f.details === 'object') ? f.details : (f?.raw || {}),
      }))
      setFindings(mapped)
      findingsRef.current = mapped
      setStatus('completed')
      try { sessionStorage.setItem(`reconFindings:${activeProgramId ?? 'default'}:${capability.id}`, JSON.stringify(mapped)) } catch { /* ignore */ }
    } catch {
      // Keep the page usable even if history cannot be loaded.
    }
  }, [capability.id, programQS, activeProgramId])

  useEffect(() => {
    loadLatestRun()
  }, [loadLatestRun])

  const log = useCallback((line: string) => {
    setLogs(prev => [...prev, `[${new Date().toISOString()}] ${line}`])
  }, [])

  const handleValueChange = (id: string, value: any) => {
    setValues(prev => ({ ...prev, [id]: value }))
  }

  const saveSettings = useCallback(async (silent = false) => {
    setSaving(true)
    if (!silent) setSavedMsg('')
    try {
      const res = await fetch('/api/gui/recon/capabilities/settings/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ capability: capability.id, settings: values }),
      })
      const data = await res.json()
      if (data.status === 'ok') {
        if (!silent) setSavedMsg('Settings saved.')
        onSettingsSaved?.(capability.id, values)
      } else if (!silent) {
        setSavedMsg(data.error || 'Save failed')
      }
    } catch (e: any) {
      if (!silent) setSavedMsg(e?.message || 'Save failed')
    } finally {
      setSaving(false)
    }
  }, [capability.id, values, onSettingsSaved])

  const handleRun = async () => {
    const targets = targetsText.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    if (!targets.length) {
      log('Enter at least one target to start.')
      return
    }
    setStatus('running')
    setFindings([])
    findingsRef.current = []
    setLogs([])
    setElapsed(0)
    setRate('0/s')
    setSelected(new Set())
    setArtifacts(null)
    startTimeRef.current = Date.now()
    const abort = new AbortController()
    abortRef.current = abort
    if (timerRef.current != null) window.clearInterval(timerRef.current)
    timerRef.current = window.setInterval(() => {
      const secs = (Date.now() - startTimeRef.current) / 1000
      setElapsed(secs)
      const count = findingsRef.current.length
      setRate(secs > 0 ? `${(count / secs).toFixed(1)}/s` : '0/s')
    }, 400)

    log(`Starting ${capability.label} for ${targets.length} target(s).`)
    try {
      await saveSettings(true)
      const response = await fetch(`/api/gui/recon/capabilities/${capability.id}/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets, settings: values, ...programParam }),
        signal: abort.signal,
      })
      if (!response.ok) {
        let errText = ''
        try { errText = await response.text() } catch { errText = `HTTP ${response.status}` }
        log(`Error: ${errText || `HTTP ${response.status}`}`)
        setStatus('failed')
        return
      }
      const reader = response.body?.getReader()
      if (!reader) {
        log('No response stream')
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
                const f: ReconFinding = {
                  id: data.id || `${Date.now()}-${findingsRef.current.length}`,
                  value: data.value ?? '',
                  kind: data.kind || data.type || 'asset',
                  type: data.type || data.kind || 'asset',
                  target: data.target || '',
                  source: data.source || capability.id,
                  confidence: data.confidence,
                  time: data.time || now,
                  summary: data.summary || '',
                  details: data.details || {},
                }
                findingsRef.current = [...findingsRef.current, f]
                setFindings(findingsRef.current)
                onFinding?.(f)
                const secs = (Date.now() - startTimeRef.current) / 1000
                setElapsed(secs)
                setRate(secs > 0 ? `${(findingsRef.current.length / secs).toFixed(1)}/s` : '0/s')
              } else if (currentEvent === 'log') {
                setLogs(prev => [...prev, `[${now}] ${data.line || ''}`])
              } else if (currentEvent === 'run') {
                setArtifacts((prev: any) => ({ ...(prev || {}), run_id: data.run_id, source_id: data.source_id }))
              } else if (currentEvent === 'error') {
                setLogs(prev => [...prev, `[${now}] Error: ${data.error || 'Unknown error'}`])
                setStatus('failed')
              } else if (currentEvent === 'completed') {
                setArtifacts((prev: any) => ({
                  ...(prev || {}), run_id: data.run_id, source_id: data.source_id,
                  elapsed_seconds: data.elapsed_seconds, errors: data.errors || [],
                }))
                setLogs(prev => [...prev, `[${now}] Completed. ${data.count ?? findingsRef.current.length} finding(s).`])
                setStatus('completed')
                loadHistory()
                loadLatestRun()
                onRefresh?.()
              }
            } catch {
              // ignore partial chunks
            }
          }
        }
      }
      setStatus(prev => (prev === 'running' ? 'completed' : prev))
    } catch (e: any) {
      if (e?.name === 'AbortError') {
        log('Scan cancelled.')
        setStatus('cancelled')
      } else {
        log(`Error: ${e?.message || e}`)
        setStatus('failed')
      }
    } finally {
      abortRef.current = null
      if (timerRef.current != null) {
        window.clearInterval(timerRef.current)
        timerRef.current = null
      }
      onRefresh?.()
    }
  }

  const handleCancel = () => {
    abortRef.current?.abort()
  }

  const kinds = useMemo(() => {
    const set = new Set<string>()
    for (const f of findings) set.add(f.kind || f.type || 'asset')
    return Array.from(set).sort()
  }, [findings])

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase()
    return findings.filter(f => {
      if (kindFilter !== 'all' && (f.kind || f.type) !== kindFilter) return false
      if (!q) return true
      const blob = `${f.value} ${f.kind || ''} ${f.target || ''} ${f.source || ''} ${f.summary || ''} ${JSON.stringify(f.details || {})}`.toLowerCase()
      return blob.includes(q)
    })
  }, [findings, search, kindFilter])

  const toggleSelected = (id: string) => {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const feedValues = (rows: ReconFinding[]) => {
    const vals = Array.from(new Set(rows.map(r => String(r.value || '').trim()).filter(Boolean)))
    if (!feedTarget || !vals.length) return
    onFeedTo(feedTarget, vals)
    log(`Fed ${vals.length} item(s) to ${feedTarget}. Input prepared (not executed).`)
  }

  const exportFindings = async (fmt: 'json' | 'csv' | 'txt') => {
    const rows = filteredFindings.length ? filteredFindings : findings
    try {
      const res = await fetch('/api/gui/recon/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ capability: capability.id, findings: rows, format: fmt }),
      })
      const data = await res.json()
      if (data.path) log(`Exported ${rows.length} finding(s) to ${data.path}`)
    } catch (e: any) {
      log(`Export failed: ${e?.message || e}`)
    }
  }

  const viewRun = async (runId: string) => {
    if (!runId) return
    setDetailsLoading(true)
    setRunDetails(null)
    try {
      const res = await fetch(`/api/gui/recon/runs/details?run_id=${encodeURIComponent(runId)}${activeProgramId != null ? `&program_id=${activeProgramId}` : ''}`)
      setRunDetails(await res.json())
    } catch (e: any) {
      setRunDetails({ status: 'error', error: e?.message || 'failed to load' })
    } finally {
      setDetailsLoading(false)
    }
  }

  const rerun = (run: ReconRun) => {
    const targets = String(run.query || '').split(',').map(s => s.trim()).filter(Boolean)
    setTargetsText(targets.join('\n'))
    log(`Loaded ${targets.length} target(s) from run #${run.id}. Click Start to run again.`)
  }

  const toggleCompare = (id: number) => {
    setCompareIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev.slice(-1), id])
    setCompareResult(null)
  }

  const compareRuns = async () => {
    if (compareIds.length < 2) return
    try {
      const res = await fetch('/api/gui/recon/history/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source_ids: compareIds, ...programParam }),
      })
      setCompareResult(await res.json())
    } catch (e: any) {
      setCompareResult({ status: 'error', error: e?.message || 'compare failed' })
    }
  }

  const deleteRun = async (id: number) => {
    try {
      await fetch(`/api/gui/recon/history/${id}`, { method: 'DELETE' })
      setHistory(prev => prev.filter(r => r.id !== id))
    } catch {
      // ignore
    }
  }

  const feedChoices = capabilities.filter(c => c.id !== capability.id && c.kind === 'scan')
  const settingCategories = Array.from(new Set(capability.settings.map(s => s.category || 'General')))

  return (
    <div className="recon-runner" style={{ padding: embedded ? 0 : 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div className="recon-runner-head">
        <div>
          <div className="recon-runner-title">{capability.label}</div>
          <div className="recon-runner-desc">{capability.description}</div>
        </div>
        <div className="recon-chip-list">
          {capability.engines?.map(e => (
            <span key={e.id} className={`recon-chip ${e.installed ? 'ok' : 'failed'}`} title={e.installed ? (e.path || 'Installed') : (e.install_hint || 'Not installed')}>
              {e.name}: {e.installed ? (e.builtin ? 'built-in' : 'installed') : 'not installed'}
            </span>
          ))}
          <span className={`recon-badge ${status === 'running' ? 'medium' : status === 'failed' ? 'failed' : status === 'completed' ? 'ok' : ''}`}>{status}</span>
        </div>
      </div>
      <div className="recon-tabs" style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
        <button type="button" className={activeTab === 'configuration' ? 'active' : ''} onClick={() => setActiveTab('configuration')}>Configuration</button>
        <button type="button" className={activeTab === 'execution' ? 'active' : ''} onClick={() => setActiveTab('execution')}>Execution</button>
        <button type="button" className={activeTab === 'findings' ? 'active' : ''} onClick={() => setActiveTab('findings')}>Findings ({findings.length})</button>
        <button type="button" className={activeTab === 'history' ? 'active' : ''} onClick={() => setActiveTab('history')}>Execution History</button>
      </div>
      <div className="recon-tab-panel">
      {activeTab === 'configuration' && (<> 
          <div className="panel">
            <div className="panel-h">Target / Input Selection</div>
            <div className="panel-b">
              <textarea
                value={targetsText}
                onChange={e => setTargetsText(e.target.value)}
                placeholder="One target per line (domain, subdomain, IP, CIDR or URL)"
                style={{ width: '100%', minHeight: 80, fontFamily: 'monospace', fontSize: 12, padding: 6 }}
              />
            </div>
          </div>
          {capability.engines && capability.engines.length > 0 && (
            <div className="panel">
              <div className="panel-h">Engines</div>
              <div className="panel-b" style={{ display: 'flex', gap: 8, flexWrap: 'wrap', fontSize: 11 }}>
                {capability.engines.map(e => (
                  <span
                    key={e.id}
                    title={e.installed ? (e.path || 'Installed') : (e.install_hint || 'Not installed - configure it in Engine Management')}
                    style={{
                      padding: '2px 8px', borderRadius: 10, border: '1px solid #333',
                      background: e.installed ? '#183a1e' : '#3a1e1e',
                      color: e.installed ? '#8f8' : '#f99',
                    }}
                  >
                    {e.name}: {e.installed ? (e.builtin ? 'built-in' : 'installed') : 'not installed'}
                  </span>
                ))}
              </div>
            </div>
          )}
          {settingCategories.map(cat => (
            <div className="panel" key={cat}>
              <div className="panel-h">{cat}</div>
              <div className="panel-b">
                {capability.settings.filter(s => (s.category || 'General') === cat).map(s => (
                  <div key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 10 }}>
                    <label style={{ flex: 1, fontSize: 13 }}>{s.display_name}</label>
                    <div style={{ width: 320 }}>
                      {s.control_type === 'checkbox' ? (
                        <input type="checkbox" checked={!!values[s.id]} onChange={e => handleValueChange(s.id, e.target.checked)} />
                      ) : s.control_type === 'number' ? (
                        <input type="number" value={values[s.id] ?? ''} onChange={e => handleValueChange(s.id, Number(e.target.value))} style={{ width: 120, padding: 4 }} />
                      ) : s.control_type === 'textarea' ? (
                        <textarea value={values[s.id] ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={{ width: '100%', minHeight: 60, fontSize: 11, padding: 4 }} />
                      ) : s.control_type === 'select' ? (
                        <select value={values[s.id] ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={{ width: '100%', padding: 4 }}>
                          {(Array.isArray(s.validation_rules?.options) ? s.validation_rules.options : []).map((opt: any) => {
                            const val = typeof opt === 'object' && opt !== null ? String(opt.value ?? opt.id ?? '') : String(opt)
                            const label = typeof opt === 'object' && opt !== null ? String(opt.label ?? val) : val
                            return <option key={val} value={val}>{label}</option>
                          })}
                        </select>
                      ) : (
                        <input type="text" value={values[s.id] ?? ''} onChange={e => handleValueChange(s.id, e.target.value)} style={{ width: '100%', padding: 4 }} />
                      )}
                    </div>
                    <span style={{ fontSize: 11, color: '#666', width: 240 }}>{s.description}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', alignItems: 'center' }}>
            {savedMsg && <span style={{ fontSize: 11, color: '#888' }}>{savedMsg}</span>}
            <button onClick={() => { setValues(defaults) }} style={{ padding: '4px 12px' }}>Reset to Defaults</button>
            <button onClick={() => saveSettings(false)} disabled={saving} style={{ padding: '4px 16px', background: '#4a9eff', color: '#fff', border: 'none', borderRadius: 4, cursor: 'pointer' }}>
              {saving ? 'Saving...' : 'Save Settings'}
            </button>
          </div>
      </>)}

      {activeTab === 'execution' && (<> 
          {lastRun && (
            <div className="panel" style={{ background: '#1a2a1a', borderColor: '#2a4a2a' }}>
              <div className="panel-b" style={{ fontSize: 12, color: '#9f9', display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
                <span>Previously scanned: run #{lastRun.id} — {lastRun.result_count ?? findings.length} finding(s), status {lastRun.status}, started {lastRun.started_at}.</span>
                <span style={{ color: '#888' }}>Findings loaded below. Start a new scan to re-run.</span>
              </div>
            </div>
          )}
          <div className="panel">
            <div className="panel-h">
              <span>Target / Input</span>
              <span style={{ display: 'flex', gap: 8 }}>
                {status !== 'running' && <button onClick={handleRun} disabled={!targetsText.trim()} style={{ padding: '2px 10px', fontSize: 11 }}>Start</button>}
                {status === 'running' && <button onClick={handleCancel} style={{ padding: '2px 10px', fontSize: 11 }}>Cancel</button>}
              </span>
            </div>
            <div className="panel-b">
              <textarea
                value={targetsText}
                onChange={e => setTargetsText(e.target.value)}
                placeholder="One target per line (domain, subdomain, IP, CIDR or URL)"
                style={{ width: '100%', minHeight: 60, fontFamily: 'monospace', fontSize: 12, padding: 6 }}
              />
            </div>
          </div>
          <div className="panel">
            <div className="panel-h">Execution Control</div>
            <div className="panel-b">
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 8, fontSize: 12 }}>
                <div><span style={{ color: '#888' }}>Status:</span> <span style={{ fontWeight: 'bold', color: status === 'running' ? '#0f0' : status === 'failed' ? '#f44' : '#fff' }}>{status}</span></div>
                <div><span style={{ color: '#888' }}>Findings:</span> {findings.length}</div>
                <div><span style={{ color: '#888' }}>Elapsed:</span> {elapsed.toFixed(1)}s</div>
                <div><span style={{ color: '#888' }}>Discovery rate:</span> {rate}</div>
                <div><span style={{ color: '#888' }}>Targets:</span> {targetsText.split(/\r?\n/).filter(s => s.trim()).length}</div>
              </div>
              <div style={{ background: '#222', borderRadius: 4, height: 6, overflow: 'hidden', marginTop: 10 }}>
                <div style={{ background: '#4a9eff', height: '100%', width: status === 'running' ? '60%' : status === 'completed' ? '100%' : '0%', transition: 'width 0.3s' }} />
              </div>
            </div>
          </div>
          <div className="panel">
            <div className="panel-h">Live Output</div>
            <div className="panel-b">
              <div style={{ background: '#0a0a0a', color: '#0f0', fontFamily: 'monospace', fontSize: 12, height: 200, overflow: 'auto', padding: 8, borderRadius: 4, border: '1px solid #222' }}>
                {logs.length === 0 ? <div style={{ color: '#555' }}>No output yet. Start a scan to see live results.</div> : logs.map((l, i) => <div key={i} style={{ whiteSpace: 'pre-wrap' }}>{l}</div>)}
              </div>
            </div>
          </div>
          {artifacts && (
            <div className="panel">
              <div className="panel-h">Run Summary</div>
              <div className="panel-b" style={{ fontSize: 12, color: '#ccc', display: 'flex', flexDirection: 'column', gap: 4 }}>
                {artifacts.run_id && <div>Run ID: <span style={{ fontFamily: 'monospace' }}>{artifacts.run_id}</span></div>}
                {artifacts.elapsed_seconds != null && <div>Duration: {artifacts.elapsed_seconds}s</div>}
                {Array.isArray(artifacts.errors) && artifacts.errors.length > 0 && <div style={{ color: '#f88' }}>Errors: {artifacts.errors.join('; ')}</div>}
                <div>Results are stored in the database immediately and are available in the unified Recon workspace.</div>
              </div>
            </div>
          )}
      </>)}

      {activeTab === 'findings' && (<> 
          <div className="panel">
            <div className="panel-h">
              <span>Findings ({filteredFindings.length} / {findings.length})</span>
              <span style={{ display: 'flex', gap: 8 }}>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => exportFindings('json')}>Export JSON</button>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => exportFindings('csv')}>Export CSV</button>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => exportFindings('txt')}>Export TXT</button>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => download(`${capability.id}.json`, JSON.stringify(filteredFindings, null, 2), 'application/json')}>Download</button>
              </span>
            </div>
            <div className="panel-b">
              <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
                <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search findings..." style={{ flex: 1, padding: 4, fontSize: 12 }} />
                <select value={kindFilter} onChange={e => setKindFilter(e.target.value)} style={{ padding: 4, fontSize: 12 }}>
                  <option value="all">All types</option>
                  {kinds.map(k => <option key={k} value={k}>{k}</option>)}
                </select>
              </div>
              <div style={{ maxHeight: 400, overflow: 'auto' }}>
                <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #444', position: 'sticky', top: 0, background: '#1a1a1a' }}>
                      <th style={{ width: 24, padding: 6 }}></th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Value</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Type</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Target</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Source</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Time</th>
                      <th style={{ textAlign: 'left', padding: 6 }}>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.length === 0 ? (
                      <tr><td colSpan={7} style={{ padding: 12, textAlign: 'center', color: '#555' }}>No findings yet.</td></tr>
                    ) : filteredFindings.map((f, i) => {
                      const id = f.id || String(i)
                      return (
                        <tr key={id} style={{ borderBottom: '1px solid #222' }}>
                          <td style={{ padding: 6 }}><input type="checkbox" checked={selected.has(id)} onChange={() => toggleSelected(id)} /></td>
                          <td style={{ padding: 6, fontFamily: 'monospace', wordBreak: 'break-all' }}>{f.value}</td>
                          <td style={{ padding: 6, color: '#9cf' }}>{f.kind || f.type}</td>
                          <td style={{ padding: 6, color: '#888' }}>{f.target}</td>
                          <td style={{ padding: 6, color: '#888' }}>{f.source}</td>
                          <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{f.time}</td>
                          <td style={{ padding: 6, color: '#aaa', fontSize: 11, maxWidth: 360 }}>
                            {f.summary ? <div>{f.summary}</div> : null}
                            <details>
                              <summary style={{ cursor: 'pointer', color: '#4a9eff' }}>JSON</summary>
                              <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 10 }}>{JSON.stringify(f.details || {}, null, 1)}</pre>
                            </details>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
          <div className="panel">
            <div className="panel-h">Feed Results To</div>
            <div className="panel-b">
              <p style={{ color: '#888', fontSize: 12, margin: '0 0 8px 0' }}>
                Forward discovered values to another capability. This prepares its target input and does not run it automatically.
              </p>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <select value={feedTarget} onChange={e => setFeedTarget(e.target.value)} style={{ padding: 4, fontSize: 12 }}>
                  <option value="">Choose capability...</option>
                  {feedChoices.map(c => <option key={c.id} value={c.id}>{c.label}</option>)}
                </select>
                <button style={{ padding: '4px 10px', fontSize: 12 }} disabled={!feedTarget || selected.size === 0} onClick={() => feedValues(filteredFindings.filter((f, i) => selected.has(f.id || String(i))))}>
                  Feed Selected ({selected.size})
                </button>
                <button style={{ padding: '4px 10px', fontSize: 12 }} disabled={!feedTarget || filteredFindings.length === 0} onClick={() => feedValues(filteredFindings)}>
                  Feed Filtered ({filteredFindings.length})
                </button>
                <button style={{ padding: '4px 10px', fontSize: 12 }} disabled={!feedTarget || findings.length === 0} onClick={() => feedValues(findings)}>
                  Feed Entire Result Set ({findings.length})
                </button>
              </div>
            </div>
          </div>
      </>)}

      {activeTab === 'history' && (<> 
        <div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
            <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={loadHistory}>Refresh</button>
            <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={clearHistory}>Clear history</button>
            <button style={{ padding: '2px 8px', fontSize: 11 }} disabled={compareIds.length < 2} onClick={compareRuns}>Compare Selected ({compareIds.length})</button>
          </div>
            {historyLoading ? (
              <div style={{ color: '#888', fontSize: 12 }}>Loading...</div>
            ) : history.length === 0 ? (
              <div style={{ color: '#888', fontSize: 12 }}>No previous runs recorded for this capability.</div>
            ) : (
              <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #444' }}>
                    <th style={{ width: 24, padding: 6 }}></th>
                    <th style={{ textAlign: 'left', padding: 6 }}>ID</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Targets</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Status</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Results</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Duration</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Started</th>
                    <th style={{ textAlign: 'left', padding: 6 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map(r => (
                    <tr key={r.id} style={{ borderBottom: '1px solid #222' }}>
                      <td style={{ padding: 6 }}><input type="checkbox" checked={compareIds.includes(r.id)} onChange={() => toggleCompare(r.id)} /></td>
                      <td style={{ padding: 6 }}>{r.id}</td>
                      <td style={{ padding: 6, fontFamily: 'monospace', maxWidth: 260, wordBreak: 'break-all' }}>{r.query}</td>
                      <td style={{ padding: 6 }}>{r.status}</td>
                      <td style={{ padding: 6 }}>{r.result_count}</td>
                      <td style={{ padding: 6 }}>{r.duration_seconds != null ? `${r.duration_seconds}s` : '-'}</td>
                      <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{r.started_at}</td>
                      <td style={{ padding: 6, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {r.run_id && <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => viewRun(r.run_id || '')}>View</button>}
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => rerun(r)}>Re-run</button>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => deleteRun(r.id)}>Delete</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {detailsLoading && <div style={{ color: '#888', fontSize: 12, marginTop: 10 }}>Loading run details...</div>}
            {runDetails && (
              <div className="panel" style={{ marginTop: 10 }}>
                <div className="panel-h">
                  <span>Run Details: {runDetails.run_id}</span>
                  <span style={{ display: 'flex', gap: 8 }}>
                    <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => download(`run-${runDetails.run_id}.json`, JSON.stringify(runDetails, null, 2), 'application/json')}>Export</button>
                    <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setRunDetails(null)}>Close</button>
                  </span>
                </div>
                <div className="panel-b">
                  {runDetails.status === 'error' ? (
                    <div style={{ color: '#f66', fontSize: 12 }}>{runDetails.error}</div>
                  ) : (
                    <>
                      <div style={{ fontSize: 12, color: '#888', marginBottom: 8 }}>Saved findings: {runDetails.findings?.length || 0} | Log lines: {runDetails.logs?.length || 0}</div>
                      <details open>
                        <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Logs ({runDetails.logs?.length || 0})</summary>
                        <div style={{ maxHeight: 180, overflow: 'auto', background: '#111', padding: 8, borderRadius: 4, marginTop: 4, fontFamily: 'monospace', fontSize: 10 }}>
                          {(runDetails.logs || []).map((l: string, i: number) => <div key={i}>{l}</div>)}
                        </div>
                      </details>
                      <details style={{ marginTop: 8 }}>
                        <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Findings ({runDetails.findings?.length || 0})</summary>
                        <div style={{ maxHeight: 220, overflow: 'auto', background: '#111', padding: 8, borderRadius: 4, marginTop: 4, fontFamily: 'monospace', fontSize: 10 }}>
                          {(runDetails.findings || []).map((f: any, i: number) => <div key={i}>{f.value} ({f.kind || f.type || 'asset'})</div>)}
                        </div>
                      </details>
                    </>
                  )}
                </div>
              </div>
            )}
            {compareResult && (
              <div className="panel" style={{ marginTop: 10 }}>
                <div className="panel-h">
                  <span>Compare Runs</span>
                  <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setCompareResult(null)}>Close</button>
                </div>
                <div className="panel-b" style={{ fontSize: 12 }}>
                  {compareResult.status === 'error' ? (
                    <div style={{ color: '#f66' }}>{compareResult.error}</div>
                  ) : (
                    <>
                      <div style={{ marginBottom: 6 }}>Run A: #{compareResult.run_a} ({compareResult.counts.a}) vs Run B: #{compareResult.run_b} ({compareResult.counts.b})</div>
                      <div style={{ color: '#6f6' }}>Added in B: {compareResult.counts.added}</div>
                      <div style={{ maxHeight: 80, overflow: 'auto', fontFamily: 'monospace', fontSize: 11 }}>{(compareResult.added || []).join(', ') || '-'}</div>
                      <div style={{ color: '#f88', marginTop: 6 }}>Removed from A: {compareResult.counts.removed}</div>
                      <div style={{ maxHeight: 80, overflow: 'auto', fontFamily: 'monospace', fontSize: 11 }}>{(compareResult.removed || []).join(', ') || '-'}</div>
                      <div style={{ color: '#aaa', marginTop: 6 }}>Common: {compareResult.counts.common}</div>
                    </>
                  )}
                </div>
              </div>
            )}
        </div>
      </>)}
      </div>
    </div>
  )
}
