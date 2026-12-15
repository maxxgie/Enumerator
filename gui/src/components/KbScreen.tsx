import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function KbScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getKb, addKb } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [entries, setEntries] = useState<RowData[]>([])
  const [q, setQ] = useState('')
  const [kind, setKind] = useState('note')
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { const r = await getKb({ q: q || undefined, program_id: activeProgramId ?? undefined }); setEntries(Array.isArray(r?.kb) ? r.kb : []) }
    catch { setEntries([]) } finally { setLoading(false) }
  }, [getKb, q, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const add = async () => {
    if (!title.trim()) { notify('error', 'Knowledge Base', 'Title required'); return }
    setBusy(true)
    try {
      const r = await addKb({ program_id: activeProgramId ?? undefined, kind, title: title.trim(), body })
      if (r?.status === 'ok') { notify('success', 'Knowledge Base', 'Entry added'); setTitle(''); setBody(''); await load() }
      else notify('error', 'Knowledge Base', r?.error || 'Failed')
    } catch (e) { notify('error', 'Knowledge Base', (e as Error)?.message || 'Failed') } finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader title="Knowledge Base" description="Search and add knowledge-base entries."
        meta={<div>Entries: {entries.length}</div>} />
      <Panel title="Add Entry">
        <div className="formgrid">
          <label>Kind
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="note">note</option>
              <option value="tech">tech</option>
              <option value="finding">finding</option>
              <option value="evidence">evidence</option>
            </select>
          </label>
          <label>Title
            <input value={title} onChange={(e) => setTitle(e.target.value)} />
          </label>
          <label style={{ gridColumn: '1 / -1' }}>Body
            <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={3} />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={add} disabled={busy}>Add Entry</button>
        </div>
      </Panel>
      <div className="section-title">Entries</div>
      <div className="rowfoot" style={{ marginBottom: 8 }}>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="search entries…" style={{ flex: 1 }} />
        <button className="ghost" onClick={() => setQ('')}>Clear</button>
      </div>
      <DataTable columns={[{ key: 'kind', label: 'Kind' }, { key: 'title', label: 'Title' }, { key: 'tags', label: 'Tags' }, { key: 'created_at', label: 'Created' }]} data={entries} loading={loading} />
    </div>
  )
}