import { useCallback, useEffect, useState } from 'react'
import { useAppStore } from '../store/appStore'
import { useApi } from '../hooks/useApi'

interface Program {
  id: number
  name: string
  platform?: string
  url?: string
  status?: string
}

interface ProgramManagerProps {
  onCount?: (count: number) => void
  onRefresh?: () => void
}

export function ProgramManager({ onCount, onRefresh }: ProgramManagerProps) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const setActiveProgram = useAppStore(s => s.setActiveProgram)
  const { listPrograms, createProgram } = useApi()

  const [programs, setPrograms] = useState<Program[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [newName, setNewName] = useState('')
  const [newPlatform, setNewPlatform] = useState('private')
  const [newUrl, setNewUrl] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const rows = await listPrograms()
      setPrograms(rows)
      onCount?.(rows.length)
      const stillValid = rows.some((p: Program) => p.id === activeProgramId)
      if (!stillValid && rows.length) {
        setActiveProgram(rows[0].id, rows[0].name)
      }
    } catch {
      setError('Failed to load programs')
    } finally {
      setLoading(false)
    }
  }, [listPrograms, activeProgramId, setActiveProgram, onCount])

  useEffect(() => { load() }, [load])

  const handleCreate = async () => {
    if (!newName.trim()) { setError('Program name required'); return }
    setBusy(true); setError(null); setNotice(null)
    try {
      const res = await createProgram({ name: newName.trim(), platform: newPlatform, url: newUrl.trim() })
      const created = res?.result
      setNewName(''); setNewUrl(''); setShowForm(false)
      if (created?.id) setActiveProgram(created.id, created.name)
      await load()
      onRefresh?.()
      setNotice('Project created')
    } catch (e) {
      setError((e as Error)?.message || 'Failed to create project')
    } finally { setBusy(false) }
  }

  const selected = programs.find(p => p.id === activeProgramId)

  return (
    <div className="panel">
      <div className="panel-h">
        <span>Programs</span>
        <div className="recon-header-actions">
          <button className="recon-btn" onClick={() => setShowForm(v => !v)}>{showForm ? 'Cancel' : 'New Project'}</button>
          <button className="recon-btn" onClick={load} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</button>
        </div>
      </div>
      <div className="panel-b">
        {error && <div style={{ color: '#f66', fontSize: 12, marginBottom: 8 }}>{error}</div>}
        {notice && <div style={{ color: '#6f6', fontSize: 12, marginBottom: 8 }}>{notice}</div>}
        {showForm && (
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
            <button className="recon-btn primary" disabled={busy} onClick={handleCreate}>{busy ? 'Creating…' : 'Create Project'}</button>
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
        {selected && (
          <div className="kv" style={{ marginTop: 12, fontSize: 11 }}>
            <div>Selected</div><div>{selected.name}</div>
            <div>Platform</div><div>{selected.platform || '—'}</div>
            <div>URL</div><div>{selected.url || '—'}</div>
          </div>
        )}
      </div>
    </div>
  )
}
