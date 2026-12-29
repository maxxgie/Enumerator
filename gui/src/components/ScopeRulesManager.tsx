import { useCallback, useEffect, useState } from 'react'
import { useAppStore } from '../store/appStore'
import { useApi } from '../hooks/useApi'

interface ScopeRule {
  id: number
  kind: string
  target_type: string
  value: string
  source?: string
}

interface ScopeRulesManagerProps {
  onCount?: (count: number) => void
  onRefresh?: () => void
}

const RULE_TYPES = ['domain', 'subdomain', 'ip', 'cidr', 'url', 'asn', 'org', 'github_org', 'cloud_account', 'wildcard']

export function ScopeRulesManager({ onCount, onRefresh }: ScopeRulesManagerProps) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const activeProgramName = useAppStore(s => s.activeProgramName)
  const { addScopeRule, removeScopeRule } = useApi()

  const [rules, setRules] = useState<ScopeRule[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [ruleKind, setRuleKind] = useState('allow')
  const [ruleType, setRuleType] = useState('domain')
  const [ruleValue, setRuleValue] = useState('')

  const load = useCallback(async (pid: number | null) => {
    if (pid == null) { setRules([]); onCount?.(0); return }
    setLoading(true)
    setError(null)
    try {
      const res = await fetch(`/api/modules/target/subtabs/scope?program_id=${pid}`)
      const payload = await res.json()
      const rows = Array.isArray(payload) ? payload : payload?.data || []
      setRules(rows)
      onCount?.(rows.length)
    } catch {
      setRules([])
      onCount?.(0)
    } finally {
      setLoading(false)
    }
  }, [onCount])

  useEffect(() => { load(activeProgramId) }, [activeProgramId, load])

  const handleAdd = async () => {
    if (activeProgramId == null) { setError('Select a project first'); return }
    if (!ruleValue.trim()) { setError('Scope value required'); return }
    setBusy(true); setError(null); setNotice(null)
    try {
      await addScopeRule(activeProgramId, { kind: ruleKind, target_type: ruleType, value: ruleValue.trim(), source: 'manual' })
      setRuleValue('')
      await load(activeProgramId)
      onRefresh?.()
      setNotice('Scope rule added')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to add scope rule')
    } finally { setBusy(false) }
  }

  const handleRemove = async (ruleId: number) => {
    if (activeProgramId == null) return
    setBusy(true); setError(null); setNotice(null)
    try {
      await removeScopeRule(activeProgramId, ruleId)
      await load(activeProgramId)
      onRefresh?.()
      setNotice('Scope rule removed')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to remove scope rule')
    } finally { setBusy(false) }
  }

  return (
    <div className="panel">
      <div className="panel-h">
        <span>Scope Rules</span>
        <div className="recon-subtitle" style={{ marginLeft: 8 }}>Program: {activeProgramName || '—'}</div>
      </div>
      <div className="panel-b">
        {error && <div style={{ color: '#f66', fontSize: 12, marginBottom: 8 }}>{error}</div>}
        {notice && <div style={{ color: '#6f6', fontSize: 12, marginBottom: 8 }}>{notice}</div>}
        <div className="kv" style={{ marginBottom: 12, gridTemplateColumns: '100px 160px 1fr auto' }}>
          <select value={ruleKind} onChange={e => setRuleKind(e.target.value)}>
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
          <select value={ruleType} onChange={e => setRuleType(e.target.value)}>
            {RULE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
          <input value={ruleValue} onChange={e => setRuleValue(e.target.value)} placeholder={ruleType === 'domain' ? 'example.com' : ruleType === 'cidr' ? '10.0.0.0/24' : 'value'} />
          <button className="recon-btn primary" disabled={busy || activeProgramId == null} onClick={handleAdd}>{busy ? 'Adding…' : 'Add'}</button>
        </div>
        <div className="section-title">Active Scope Rules ({rules.length})</div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Kind</th><th>Target Type</th><th>Value</th><th>Source</th><th></th></tr></thead>
            <tbody>
              {loading && <tr><td colSpan={6}>Loading…</td></tr>}
              {!loading && rules.length === 0 && <tr><td colSpan={6}>No scope rules yet.</td></tr>}
              {!loading && rules.map(r => (
                <tr key={r.id}>
                  <td>{r.id}</td>
                  <td>{r.kind}</td>
                  <td>{r.target_type}</td>
                  <td>{r.value}</td>
                  <td>{r.source || '—'}</td>
                  <td><button className="recon-btn" disabled={busy} onClick={() => handleRemove(r.id)}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
