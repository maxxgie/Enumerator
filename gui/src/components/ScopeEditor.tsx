import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'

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

interface ScopeEditorProps {
  onRefresh?: () => void
}

const TARGET_TYPES = ['domain', 'subdomain', 'ip', 'cidr', 'url', 'port']
const KINDS = ['allow', 'deny']

export function ScopeEditor({ onRefresh }: ScopeEditorProps) {
  const { listPrograms, createProgram, addScopeRule, removeScopeRule } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const setActiveProgram = useAppStore((s) => s.setActiveProgram)
  const [programs, setPrograms] = useState<Program[]>([])
  const [rules, setRules] = useState<ScopeRule[]>([])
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
      const stillValid = rows.some((p) => p.id === activeProgramId)
      if (!stillValid && rows.length) {
        setActiveProgram(rows[0].id, rows[0].name)
      }
    } catch (e) {
      setError('Failed to load programs')
    }
  }, [listPrograms, activeProgramId, setActiveProgram])

  const loadRules = useCallback(async (pid: number | null) => {
    if (pid == null) { setRules([]); return }
    setLoading(true)
    try {
      const res = await fetch(`/api/modules/target/subtabs/scope?program_id=${pid}`)
      const payload = await res.json()
      const rows = Array.isArray(payload) ? payload : payload?.data || []
      setRules(rows)
    } catch (e) {
      setRules([])
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadPrograms() }, [loadPrograms])
  useEffect(() => { loadRules(activeProgramId) }, [activeProgramId, loadRules])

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
      onRefresh?.()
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
      onRefresh?.()
    } catch (e) {
      setError((e as Error)?.message || 'Failed to add scope rule')
    } finally { setBusy(false) }
  }

  const handleRemove = async (ruleId: number) => {
    if (activeProgramId == null) return
    setBusy(true); setError(null); setNotice(null)
    try {
      await removeScopeRule(activeProgramId, ruleId)
      await loadRules(activeProgramId)
      setNotice('Scope rule removed')
      onRefresh?.()
    } catch (e) {
      setError((e as Error)?.message || 'Failed to remove scope rule')
    } finally { setBusy(false) }
  }

  const selected = programs.find((p) => p.id === activeProgramId)

  return (
    <div className="panel">
      <div className="panel-h">
        <span>Scope Management</span>
        <div>
          <select
            value={activeProgramId ?? ''}
            onChange={(e) => {
              const id = e.target.value ? Number(e.target.value) : null
              const p = programs.find((x) => x.id === id)
              setActiveProgram(id, p?.name ?? null)
            }}
            style={{ marginRight: '8px' }}
          >
            {programs.length === 0 && <option value="">No projects</option>}
            {programs.map((p) => (
              <option key={p.id} value={p.id}>{p.name}{p.status ? ` (${p.status})` : ''}</option>
            ))}
          </select>
          <button className="primary" onClick={() => setShowProgramForm((v) => !v)}>
            {showProgramForm ? 'Cancel' : 'New Project'}
          </button>
        </div>
      </div>
      <div className="panel-b">
        {error && <div className="tag" style={{ color: '#DC3545', marginBottom: '8px' }}>{error}</div>}
        {notice && <div className="tag" style={{ color: '#28A745', marginBottom: '8px' }}>{notice}</div>}

        {showProgramForm && (
          <div className="kv" style={{ marginBottom: '12px', gridTemplateColumns: '120px 1fr' }}>
            <div>Name</div>
            <input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="Project name" />
            <div>Platform</div>
            <select value={newPlatform} onChange={(e) => setNewPlatform(e.target.value)}>
              <option value="private">Private</option>
              <option value="public">Public</option>
              <option value="internal">Internal</option>
            </select>
            <div>URL</div>
            <input value={newUrl} onChange={(e) => setNewUrl(e.target.value)} placeholder="https://example.com" />
            <div></div>
            <button className="primary" disabled={busy} onClick={handleCreateProgram}>Create Project</button>
          </div>
        )}

        {selected && (
          <div className="kv" style={{ marginBottom: '12px', fontSize: '11px' }}>
            <div>Selected</div><div>{selected.name}</div>
            <div>Platform</div><div>{selected.platform || '—'}</div>
            <div>URL</div><div>{selected.url || '—'}</div>
          </div>
        )}

        <div className="section-title">Add Scope Domain / Target</div>
        <div className="kv" style={{ marginBottom: '12px', gridTemplateColumns: '100px 140px 1fr auto' }}>
          <select value={ruleKind} onChange={(e) => setRuleKind(e.target.value)}>
            {KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
          </select>
          <select value={ruleType} onChange={(e) => setRuleType(e.target.value)}>
            {TARGET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <input
            value={ruleValue}
            onChange={(e) => setRuleValue(e.target.value)}
            placeholder={ruleType === 'domain' ? 'example.com' : ruleType === 'cidr' ? '10.0.0.0/24' : 'value'}
          />
          <button className="primary" disabled={busy || activeProgramId == null} onClick={handleAddRule}>Add</button>
        </div>

        <div className="section-title">Active Scope Rules ({rules.length})</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th><th>Type</th><th>Target Type</th><th>Value</th><th>Source</th><th></th>
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr><td colSpan={6}>Loading…</td></tr>
              )}
              {!loading && rules.length === 0 && (
                <tr><td colSpan={6}>No scope rules yet — add a domain above to define what gets scanned.</td></tr>
              )}
              {!loading && rules.map((r) => (
                <tr key={r.id}>
                  <td>{r.id}</td>
                  <td>{r.kind}</td>
                  <td>{r.target_type}</td>
                  <td>{r.value}</td>
                  <td>{r.source || '—'}</td>
                  <td>
                    <button className="ghost" disabled={busy} onClick={() => handleRemove(r.id)}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}