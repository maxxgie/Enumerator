import { useEffect, useState, type MouseEvent } from 'react'
import { useApi } from '../hooks/useApi'

interface ProjectSelectProps {
  onChoose: (programId: number, name: string) => void
  onCancel?: () => void
  currentProgramId?: number | null
}

interface ProgramRow {
  id: number
  name: string
  platform?: string
  url?: string
  [k: string]: unknown
}

export function ProjectSelect({ onChoose, onCancel, currentProgramId }: ProjectSelectProps) {
  const { listPrograms, createProgram, deleteProgram, addScopeRule } = useApi()
  const [programs, setPrograms] = useState<ProgramRow[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [name, setName] = useState('')
  const [platform, setPlatform] = useState('private')
  const [url, setUrl] = useState('')
  const [inScope, setInScope] = useState('')
  const [outScope, setOutScope] = useState('')

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    listPrograms()
      .then((rows) => { if (!cancelled) setPrograms(rows) })
      .catch((e) => { if (!cancelled) setError(e?.message || 'Failed to load projects') })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [listPrograms])

  const splitList = (text: string) =>
    text.split(/[\s,]+/).map((d) => d.trim()).filter(Boolean)

  const createProject = async () => {
    if (!name.trim()) { setError('Project name is required'); return }
    setBusy(true); setError(null)
    try {
      const res = await createProgram({ name: name.trim(), platform, url: url.trim() })
      const pid = res?.result?.id ?? res?.id ?? null
      if (pid == null) throw new Error('Project created but no id returned')
      for (const value of splitList(inScope)) {
        try { await addScopeRule(pid, { kind: 'allow', target_type: 'domain', value, source: 'manual' }) } catch { /* skip bad rule */ }
      }
      for (const value of splitList(outScope)) {
        try { await addScopeRule(pid, { kind: 'deny', target_type: 'domain', value, source: 'manual' }) } catch { /* skip bad rule */ }
      }
      onChoose(pid, name.trim())
    } catch (e) {
      setError(e instanceof Error && e.message ? e.message : 'Failed to create project')
    } finally {
      setBusy(false)
    }
  }

  const removeProject = async (e: MouseEvent, p: ProgramRow) => {
    e.stopPropagation()
    if (!window.confirm(`Delete project "${p.name}" (#${p.id})? This permanently removes all of its data.`)) return
    setBusy(true); setError(null)
    try {
      await deleteProgram(p.id)
      setPrograms((cur) => cur.filter((x) => x.id !== p.id))
    } catch (err) {
      setError(err instanceof Error && err.message ? err.message : 'Failed to delete project')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="projwrap">
      <div className="projhead">
        <div className="brandline">
          <div style={{ width: 30, height: 30, background: 'var(--burp)', color: '#fff', display: 'grid', placeItems: 'center', fontWeight: 800, fontSize: 11, borderRadius: 2 }}>TS</div>
          <div>
            <h1>Select a project</h1>
            <p>Choose a project you worked on previously, or create a new one with its scope.</p>
          </div>
        </div>
      </div>

      <div className="projcols">
        <div>
          <div className="section-title">Your projects</div>
          {loading ? (
            <div className="projempty">Loading projects…</div>
          ) : programs.length === 0 ? (
            <div className="projempty">No projects yet. Create your first project on the right.</div>
          ) : (
            <div className="projlist">
              {programs.map((p) => (
                <div
                  key={p.id}
                  className="projcard"
                  role="button"
                  tabIndex={0}
                  onClick={() => onChoose(p.id, p.name)}
                  onKeyDown={(e) => { if (e.key === 'Enter') onChoose(p.id, p.name) }}
                  style={p.id === currentProgramId ? { borderColor: 'var(--burp)' } : undefined}
                >
                  <span className="pc-name">{p.name}{p.id === currentProgramId ? '  ·  current' : ''}</span>
                  <span className="pc-meta">
                    <span>{p.platform || 'private'}</span>
                    {p.url ? <span>{p.url}</span> : null}
                    <span>#{p.id}</span>
                  </span>
                  <button
                    type="button"
                    className="ghost"
                    style={{ marginTop: 8 }}
                    disabled={busy}
                    onClick={(e) => removeProject(e, p)}
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          )}
          {onCancel && (
            <div style={{ marginTop: 14 }}>
              <button className="ghost" onClick={onCancel} disabled={busy}>Back to workspace</button>
            </div>
          )}
        </div>

        <div className="projnew">
          <div className="section-title">Create a new project</div>
          {error && <div style={{ color: 'var(--bad)', fontSize: 11, marginBottom: 6 }}>{error}</div>}
          <label>Project name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Bug Bounty" autoFocus />
          <div className="row2" style={{ marginTop: 10 }}>
            <div>
              <label>Platform</label>
              <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
                <option value="private">Private</option>
                <option value="public">Public</option>
                <option value="internal">Internal</option>
              </select>
            </div>
            <div>
              <label>URL (optional)</label>
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://acme.com" />
            </div>
          </div>
          <label style={{ marginTop: 10 }}>In-scope domains</label>
          <textarea value={inScope} onChange={(e) => setInScope(e.target.value)} placeholder={'acme.com\n*.acme.com'} rows={3} />
          <p className="hint">Targets that may be scanned. One per line or comma-separated.</p>
          <label style={{ marginTop: 10 }}>Out-of-scope domains</label>
          <textarea value={outScope} onChange={(e) => setOutScope(e.target.value)} placeholder={'status.acme.com\nblog.acme.com'} rows={2} />
          <p className="hint">Targets that must never be scanned. One per line or comma-separated.</p>
          <div className="actions">
            <button className="primary" onClick={createProject} disabled={busy}>{busy ? 'Creating…' : 'Create & Open'}</button>
          </div>
        </div>
      </div>
    </div>
  )
}