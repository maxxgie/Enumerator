import { useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'

interface AuthorizationPanelProps {
  programId: number | null
  onStatus?: (authorized: boolean) => void
}

interface ScopeRule {
  id: number
  value: string
  [k: string]: unknown
}

export function AuthorizationPanel({ programId, onStatus }: AuthorizationPanelProps) {
  const { listScopeRules, addScopeRule, removeScopeRule } = useApi()
  const [roots, setRoots] = useState<ScopeRule[]>([])
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = async () => {
    if (programId == null) { setRoots([]); return }
    try {
      const rules = await listScopeRules(programId)
      const auth = rules.filter((r) => String(r.kind) === 'authorize' && r.value)
      setRoots(auth)
      onStatus?.(auth.length > 0)
    } catch (e) {
      setError((e as Error)?.message || 'Failed to load authorization')
    }
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { void load() }, [programId])

  const addRoot = async () => {
    const v = value.trim().toLowerCase().replace(/\.+$/, '')
    if (!v || programId == null) { setError('Enter a root domain to authorize'); return }
    setBusy(true); setError(null)
    try {
      await addScopeRule(programId, { kind: 'authorize', target_type: 'domain', value: v, source: 'authorization' })
      setValue('')
      await load()
    } catch (e) {
      setError((e as Error)?.message || 'Failed to authorize')
    } finally { setBusy(false) }
  }

  const removeRoot = async (id: number) => {
    if (programId == null) return
    setBusy(true); setError(null)
    try {
      await removeScopeRule(programId, id)
      await load()
    } catch (e) {
      setError((e as Error)?.message || 'Failed to remove')
    } finally { setBusy(false) }
  }

  const authorized = roots.length > 0

  return (
    <div className="panel" style={{ marginTop: 12 }}>
      <div className="panel-h">
        <span>Active-scan authorization</span>
        <span className="tag" style={authorized ? { color: 'var(--good, #2e7d32)' } : { color: 'var(--bad)' }}>
          {authorized ? 'authorized' : 'not authorized'}
        </span>
      </div>
      <div className="panel-b">
        <p style={{ margin: '0 0 10px', fontSize: 11.5, color: 'var(--muted)' }}>
          Active and Full reconnaissance send live traffic. The platform refuses those runs unless the
          target root is explicitly authorized here. Add the exact root you will scan (for example the
          apex domain <strong>example.com</strong>, not a subdomain) — a run of <strong>example.com</strong> is
          only covered when an authorized root equals it or is a parent of it. Only authorize roots you
          are permitted to test.
        </p>
        {error && <div style={{ color: 'var(--bad)', fontSize: 11, marginBottom: 8 }}>{error}</div>}
        {roots.length > 0 ? (
          <div className="projlist" style={{ maxHeight: 'none', marginBottom: 10 }}>
            {roots.map((r) => (
              <div key={r.id} className="projcard" style={{ cursor: 'default', flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="pc-name">{r.value}</span>
                <button className="ghost" disabled={busy} onClick={() => removeRoot(r.id)}>Revoke</button>
              </div>
            ))}
          </div>
        ) : (
          <div className="projempty" style={{ marginBottom: 10 }}>No authorized roots. Active scans will be refused.</div>
        )}
        <div style={{ display: 'flex', gap: 8 }}>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="example.com"
            style={{ flex: 1 }}
            onKeyDown={(e) => { if (e.key === 'Enter') void addRoot() }}
          />
          <button className="primary" disabled={busy || programId == null} onClick={addRoot}>Authorize</button>
        </div>
      </div>
    </div>
  )
}