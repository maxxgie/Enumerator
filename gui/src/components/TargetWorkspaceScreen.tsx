import { useCallback, useEffect, useState } from 'react'
import { useAppStore } from '../store/appStore'
import { useApi } from '../hooks/useApi'
import { ReconTargetsScreen } from './ReconWorkspaceViews'

interface Program {
  id: number
  name: string
  platform?: string
  url?: string
  status?: string
}

interface ScopeRule {
  id: number
  kind: string
  target_type: string
  value: string
  source?: string
}

interface TargetRow {
  id: number
  value: string
  type: string
  excluded?: boolean
  in_scope?: boolean
}

const STEPS = [
  { id: 'programs', label: '1. Programs', subtitle: 'Create and select the engagement program.' },
  { id: 'targets', label: '2. Targets', subtitle: 'Capture root/wildcard domains, URLs, IPs, CIDRs, ASNs, orgs and exclusions.' },
  { id: 'scope', label: '3. Scope Rules', subtitle: 'Define allow and deny rules that drive validation.' },
  { id: 'inventory', label: '4. Target Inventory', subtitle: 'Review the initial target inventory and scope status.' },
]

export function TargetWorkspaceScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const setActiveProgram = useAppStore(s => s.setActiveProgram)
  const activeProgramName = useAppStore(s => s.activeProgramName)
  const { listPrograms, createProgram, addScopeRule, removeScopeRule } = useApi()

  const [step, setStep] = useState('programs')
  const [programs, setPrograms] = useState<Program[]>([])
  const [rules, setRules] = useState<ScopeRule[]>([])
  const [targets, setTargets] = useState<TargetRow[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const [newName, setNewName] = useState('')
  const [newPlatform, setNewPlatform] = useState('private')
  const [newUrl, setNewUrl] = useState('')
  const [showProgramForm, setShowProgramForm] = useState(false)

  const [ruleKind, setRuleKind] = useState('allow')
  const [ruleType, setRuleType] = useState('domain')
  const [ruleValue, setRuleValue] = useState('')

  const loadPrograms = useCallback(async () => {
    try {
      const rows = await listPrograms()
      setPrograms(rows)
      const stillValid = rows.some((p: Program) => p.id === activeProgramId)
      if (!stillValid && rows.length) {
        setActiveProgram(rows[0].id, rows[0].name)
      }
    } catch {
      setError('Failed to load programs')
    }
  }, [listPrograms, activeProgramId, setActiveProgram])

  const loadRules = useCallback(async (pid: number | null) => {
    if (pid == null) { setRules([]); return }
    try {
      const res = await fetch(`/api/modules/target/subtabs/scope?program_id=${pid}`)
      const payload = await res.json()
      const rows = Array.isArray(payload) ? payload : payload?.data || []
      setRules(rows)
    } catch {
      setRules([])
    }
  }, [])

  const loadTargets = useCallback(async (pid: number | null) => {
    if (pid == null) { setTargets([]); return }
    try {
      const res = await fetch(`/api/gui/recon/targets?program_id=${pid}`)
      const data = await res.json()
      setTargets(Array.isArray(data.targets) ? data.targets : [])
    } catch {
      setTargets([])
    }
  }, [])

  const reloadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    await Promise.all([loadPrograms(), loadRules(activeProgramId), loadTargets(activeProgramId)])
    setLoading(false)
  }, [loadPrograms, loadRules, loadTargets, activeProgramId])

  useEffect(() => { reloadAll() }, [reloadAll, refreshKey])

  useEffect(() => { loadRules(activeProgramId) }, [activeProgramId, loadRules])
  useEffect(() => { loadTargets(activeProgramId) }, [activeProgramId, loadTargets])

  const handleCreateProgram = async () => {
    if (!newName.trim()) { setError('Program name required'); return }
    setBusy(true); setError(null); setNotice(null)
    try {
      const res = await createProgram({ name: newName.trim(), platform: newPlatform, url: newUrl.trim() })
      const created = res?.result
      setNewName(''); setNewUrl(''); setShowProgramForm(false)
      if (created?.id) setActiveProgram(created.id, created.name)
      await loadPrograms()
      setNotice('Project created')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to create project')
    } finally { setBusy(false) }
  }

  const handleAddRule = async () => {
    if (activeProgramId == null) { setError('Select a project first'); return }
    if (!ruleValue.trim()) { setError('Scope value required'); return }
    setBusy(true); setError(null); setNotice(null)
    try {
      await addScopeRule(activeProgramId, { kind: ruleKind, target_type: ruleType, value: ruleValue.trim(), source: 'manual' })
      setRuleValue('')
      await loadRules(activeProgramId)
      setNotice('Scope rule added')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to add scope rule')
    } finally { setBusy(false) }
  }

  const handleRemoveRule = async (ruleId: number) => {
    if (activeProgramId == null) return
    setBusy(true); setError(null); setNotice(null)
    try {
      await removeScopeRule(activeProgramId, ruleId)
      await loadRules(activeProgramId)
      setNotice('Scope rule removed')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to remove scope rule')
    } finally { setBusy(false) }
  }

  const selectedProgram = programs.find(p => p.id === activeProgramId)

  const totalTargets = targets.length
  const excludedCount = targets.filter(t => t.excluded).length
  const outOfScopeCount = targets.filter(t => t.in_scope === false).length
  const inScopeCount = totalTargets - outOfScopeCount

  const kpis: Array<[string, number | string, boolean]> = [
    ['Programs', programs.length, false],
    ['Targets', totalTargets, false],
    ['In scope', inScopeCount, true],
    ['Excluded', excludedCount, false],
    ['Out of scope', outOfScopeCount, false],
    ['Scope rules', rules.length, false],
  ]

  const stepDef = STEPS.find(s => s.id === step) || STEPS[0]

  return (
    <div className="recon-workspace">
      <div className="recon-sticky">
        <div className="recon-header">
          <div>
            <h3 className="recon-workspace-title-sm">Target</h3>
            <div className="recon-subtitle">{stepDef.subtitle}</div>
          </div>
          <div className="recon-header-actions">
            <button className="recon-btn" onClick={reloadAll} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</button>
            <button className="recon-btn" onClick={() => { const blob = new Blob([JSON.stringify(targets, null, 2)], { type: 'application/json' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'target-inventory.json'; a.click(); URL.revokeObjectURL(url) }}>Export JSON</button>
          </div>
        </div>
        <div className="tabs recon-tabs recon-main-tabs" role="tablist" aria-label="Target steps">
          {STEPS.map(s => (
            <button key={s.id} role="tab" aria-selected={step === s.id} className={step === s.id ? 'active' : ''} onClick={() => setStep(s.id)}>
              {s.label}
            </button>
          ))}
        </div>
        <div className="recon-kpis">
          {kpis.map(([label, value, live]) => (
            <div key={label} className={`recon-kpi ${live ? 'live' : ''}`}>
              <span className="recon-kpi-label">{label}</span>
              <span className="recon-kpi-value">{value}</span>
            </div>
          ))}
        </div>
      </div>

      {error && <div className="recon-export-note" style={{ color: '#f66', borderColor: 'rgba(246,102,102,0.35)', background: 'rgba(246,102,102,0.08)' }}>{error}</div>}
      {notice && <div className="recon-export-note">{notice}</div>}

      {step === 'programs' && (
        <div className="panel">
          <div className="panel-h">
            <span>Programs</span>
            <div className="recon-header-actions">
              <button className="recon-btn" onClick={() => setShowProgramForm(v => !v)}>{showProgramForm ? 'Cancel' : 'New Project'}</button>
            </div>
          </div>
          <div className="panel-b">
            {showProgramForm && (
              <div className="kv" style={{ marginBottom: 12, gridTemplateColumns: '110px 1fr' }}>
                <div>Name</div>
                <input value={newName} onChange={e => setNewName(e.target.value)} placeholder="Project name" />
                <div>Platform</div>
                <select value={newPlatform} onChange={e => setNewPlatform(e.target.value)}>
                  <option value="private">Private</option>
                  <option value="public">Public</option>
                  <option value="internal">Internal</option>
                </select>
                <div>URL</div>
                <input value={newUrl} onChange={e => setNewUrl(e.target.value)} placeholder="https://example.com" />
                <div></div>
                <button className="recon-btn primary" disabled={busy} onClick={handleCreateProgram}>{busy ? 'Creating…' : 'Create Project'}</button>
              </div>
            )}
            <div className="recon-overview-strip" style={{ flexWrap: 'wrap' }}>
              {programs.length === 0 && <div style={{ color: '#888', fontSize: 12 }}>No programs yet. Create one above.</div>}
              {programs.map(p => (
                <button
                  key={p.id}
                  className={`recon-btn ${p.id === activeProgramId ? 'active primary' : ''}`}
                  onClick={() => setActiveProgram(p.id, p.name)}
                  title={p.url || ''}
                >
                  {p.name}{p.status ? ` (${p.status})` : ''}
                </button>
              ))}
            </div>
            {selectedProgram && (
              <div className="kv" style={{ marginTop: 12, fontSize: 11 }}>
                <div>Selected</div><div>{selectedProgram.name}</div>
                <div>Platform</div><div>{selectedProgram.platform || '—'}</div>
                <div>URL</div><div>{selectedProgram.url || '—'}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {step === 'targets' && (
        <ReconTargetsScreen />
      )}

      {step === 'scope' && (
        <div className="panel">
          <div className="panel-h">
            <span>Scope Rules</span>
            <div className="recon-subtitle" style={{ marginLeft: 8 }}>Program: {activeProgramName || '—'}</div>
          </div>
          <div className="panel-b">
            <div className="kv" style={{ marginBottom: 12, gridTemplateColumns: '100px 140px 1fr auto' }}>
              <select value={ruleKind} onChange={e => setRuleKind(e.target.value)}>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
              <select value={ruleType} onChange={e => setRuleType(e.target.value)}>
                {['domain', 'subdomain', 'ip', 'cidr', 'url', 'asn', 'org', 'github_org', 'cloud_account', 'wildcard'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
              <input value={ruleValue} onChange={e => setRuleValue(e.target.value)} placeholder={ruleType === 'domain' ? 'example.com' : ruleType === 'cidr' ? '10.0.0.0/24' : 'value'} />
              <button className="recon-btn primary" disabled={busy || activeProgramId == null} onClick={handleAddRule}>{busy ? 'Adding…' : 'Add'}</button>
            </div>
            <div className="section-title">Active Scope Rules ({rules.length})</div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>ID</th><th>Kind</th><th>Target Type</th><th>Value</th><th>Source</th><th></th></tr></thead>
                <tbody>
                  {rules.length === 0 && <tr><td colSpan={6}>No scope rules yet.</td></tr>}
                  {rules.map(r => (
                    <tr key={r.id}>
                      <td>{r.id}</td>
                      <td>{r.kind}</td>
                      <td>{r.target_type}</td>
                      <td>{r.value}</td>
                      <td>{r.source || '—'}</td>
                      <td><button className="recon-btn" disabled={busy} onClick={() => handleRemoveRule(r.id)}>Remove</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {step === 'inventory' && (
        <div className="panel">
          <div className="panel-h"><span>Target Inventory</span><span className="tag">{targets.length} targets</span></div>
          <div className="panel-b">
            {targets.length === 0 ? (
              <div style={{ color: '#888', fontSize: 12 }}>No targets yet. Add targets in step 2.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Target</th><th>Type</th><th>Scope</th><th>Excluded</th></tr></thead>
                  <tbody>
                    {targets.map(t => (
                      <tr key={t.id} style={{ opacity: t.excluded ? 0.6 : 1 }}>
                        <td style={{ fontFamily: 'monospace' }}>{t.value}</td>
                        <td>{t.type}</td>
                        <td style={{ color: t.in_scope ? '#6f6' : '#f88' }}>{t.in_scope ? 'In scope' : 'Out of scope'}</td>
                        <td>{t.excluded ? 'Yes' : 'No'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
