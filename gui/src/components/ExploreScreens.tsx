import { useState, useEffect, useCallback } from 'react'

interface FindingRow {
  id: number
  duplicate_of?: unknown
  [k: string]: unknown
}

interface DupGroup {
  count?: number
  findings?: FindingRow[]
  [k: string]: unknown
}

type RowData = Record<string, unknown>
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value ?? '')
  }
}

function PreBlock({ value }: { value: unknown }) {
  return (
    <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 420, overflow: 'auto', marginTop: 10 }}>
      {typeof value === 'string' ? value : pretty(value)}
    </pre>
  )
}

// ---------------------------------------------------------------------------
// API Explorer: browse the live route table and call routes in-process.
// ---------------------------------------------------------------------------
export function ApiExplorerScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [routes, setRoutes] = useState<RowData[]>([])
  const [filter, setFilter] = useState('')
  const [methodFilter, setMethodFilter] = useState('')
  const [method, setMethod] = useState('GET')
  const [path, setPath] = useState('')
  const [bodyText, setBodyText] = useState('')
  const [result, setResult] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/apiexplorer/routes')
      setRoutes(Array.isArray(r?.routes) ? r.routes : [])
    } catch {
      setRoutes([])
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const pick = (row: Record<string, unknown>) => {
    setMethod(typeof row.method === 'string' && row.method ? row.method : 'GET')
    setPath(typeof row.path === 'string' ? row.path : '')
  }

  const call = async () => {
    let body: unknown = undefined
    if (bodyText.trim()) {
      try {
        body = JSON.parse(bodyText)
      } catch {
        notify('error', 'API Explorer', 'Body must be valid JSON')
        return
      }
    }
    setBusy(true)
    try {
      const r = await guiPost('/gui/apiexplorer/call', { method, path: path.trim(), body })
      setResult(r)
      if (r?.status !== 'ok') notify('error', 'API Explorer', r?.error || 'Call failed')
    } catch (e) {
      notify('error', 'API Explorer', (e as Error)?.message || 'Call failed')
    } finally {
      setBusy(false)
    }
  }

  const visible = routes.filter((r) => {
    if (methodFilter && r.method !== methodFilter) return false
    if (filter.trim() && !String(r.path).toLowerCase().includes(filter.trim().toLowerCase())) return false
    return true
  })

  return (
    <div>
      <PageHeader
        title="API Explorer"
        description="Every route mounted on this server. Select a route to load it into the caller, then send it in-process."
        meta={<div>Routes: {routes.length} · showing {visible.length}</div>}
      />
      <Panel title="Call Route">
        <div className="formgrid">
          <label>Method
            <select value={method} onChange={(e) => setMethod(e.target.value)}>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label>Path
            <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="/gui/health or /programs" />
          </label>
          <label>Body (JSON, optional)
            <textarea value={bodyText} onChange={(e) => setBodyText(e.target.value)} rows={4} placeholder='{"key": "value"}' />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={call} disabled={busy || !path.trim()}>Send Request</button>
        </div>
        {result != null && <PreBlock value={result} />}
      </Panel>
      <Panel title="Filter Routes">
        <div className="formgrid">
          <label>Contains
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="/findings" />
          </label>
          <label>Method
            <select value={methodFilter} onChange={(e) => setMethodFilter(e.target.value)}>
              <option value="">(all)</option>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
        </div>
      </Panel>
      <div className="section-title">Routes (click a row to load it)</div>
      <DataTable
        columns={[
          { key: 'method', label: 'Method' },
          { key: 'path', label: 'Path' }
        ]}
        data={visible}
        loading={loading}
        onRowClick={pick}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Job Inspector: task queue rows with detail, retry and cancel.
// ---------------------------------------------------------------------------
export function JobInspectorScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [tasks, setTasks] = useState<RowData[]>([])
  const [dead, setDead] = useState<RowData[]>([])
  const [stats, setStats] = useState<unknown>(null)
  const [statusFilter, setStatusFilter] = useState('')
  const [selected, setSelected] = useState<RowData | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const q = statusFilter ? `?status=${encodeURIComponent(statusFilter)}&limit=200` : '?limit=200'
      const r = await guiGet(`/gui/jobs${q}`)
      setTasks(Array.isArray(r?.tasks) ? r.tasks : [])
      setDead(Array.isArray(r?.dead) ? r.dead : [])
      setStats(r?.stats ?? null)
    } catch {
      setTasks([]); setDead([])
    } finally {
      setLoading(false)
    }
  }, [guiGet, statusFilter])

  useEffect(() => { load() }, [load, refreshKey])

  const open = async (id: number) => {
    try {
      const r = await guiGet(`/gui/jobs/${id}/detail`)
      if (r?.status === 'ok') {
        setSelected(r.job)
      } else {
        notify('error', 'Job Inspector', r?.error || 'Job not found')
      }
    } catch (e) {
      notify('error', 'Job Inspector', (e as Error)?.message || 'Failed to load job')
    }
  }

  const retry = async (id: number) => {
    if (!window.confirm(`Retry job ${id}? It will be requeued.`)) return
    setBusy(true)
    try {
      const r = await guiPost(`/gui/jobs/${id}/retry`, {})
      if (r?.status === 'ok') {
        notify('info', 'Job Inspector', `Job ${id} requeued`)
        await load()
      } else {
        notify('error', 'Job Inspector', r?.error || 'Retry failed')
      }
    } catch (e) {
      notify('error', 'Job Inspector', (e as Error)?.message || 'Retry failed')
    } finally {
      setBusy(false)
    }
  }

  const cancel = async (id: number) => {
    if (!window.confirm(`Cancel job ${id}?`)) return
    setBusy(true)
    try {
      const r = await guiPost(`/gui/jobs/${id}/cancel`, { reason: 'cancelled from GUI' })
      if (r?.status === 'ok') {
        notify('info', 'Job Inspector', `Job ${id} cancelled`)
        setSelected(null)
        await load()
      } else {
        notify('error', 'Job Inspector', r?.error || 'Cancel failed')
      }
    } catch (e) {
      notify('error', 'Job Inspector', (e as Error)?.message || 'Cancel failed')
    } finally {
      setBusy(false)
    }
  }

  const statRows = stats && typeof stats === 'object'
    ? Object.entries(stats as Record<string, unknown>).map(([k, v]) => ({ key: k, value: v && typeof v === 'object' ? pretty(v) : String(v ?? '') }))
    : []

  const columns = [
    { key: 'id', label: 'ID' },
    { key: 'name', label: 'Name' },
    { key: 'queue', label: 'Queue' },
    { key: 'status', label: 'Status' },
    { key: 'attempts', label: 'Attempts' },
    { key: 'worker', label: 'Worker' },
    { key: 'created_at', label: 'Created' },
    { key: 'actions', label: '' }
  ]

  const withActions = (rows: RowData[]) => rows.map((t) => ({
    ...t,
    actions: (
      <span>
        <button className="ghost" onClick={(e) => { e.stopPropagation(); open(Number(t.id)) }}>Detail</button>{' '}
        <button className="ghost" onClick={(e) => { e.stopPropagation(); retry(Number(t.id)) }} disabled={busy}>Retry</button>{' '}
        <button className="ghost" onClick={(e) => { e.stopPropagation(); cancel(Number(t.id)) }} disabled={busy}>Cancel</button>
      </span>
    )
  }))

  return (
    <div>
      <PageHeader
        title="Job Inspector"
        description="Background task queue: inspect payloads and results, retry dead/failed jobs, cancel queued work."
        meta={<div>Tasks: {tasks.length} · Dead: {dead.length}</div>}
      />
      {statRows.length > 0 && (
        <Panel title="Queue Statistics">
          <DataTable columns={[{ key: 'key', label: 'Metric' }, { key: 'value', label: 'Value' }]} data={statRows} />
        </Panel>
      )}
      <Panel title="Filter">
        <div className="formgrid">
          <label>Status
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">(all)</option>
              {['queued', 'running', 'done', 'failed', 'dead', 'cancelled'].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
        </div>
      </Panel>
      <div className="section-title">Tasks</div>
      <DataTable columns={columns} data={withActions(tasks)} loading={loading} onRowClick={(row) => open(Number(row.id))} />
      {dead.length > 0 && (
        <>
          <div className="section-title">Dead-Letter Jobs</div>
          <DataTable columns={columns} data={withActions(dead)} loading={loading} onRowClick={(row) => open(Number(row.id))} />
        </>
      )}
      {selected != null && (
        <Panel title={`Job ${selected.id} — ${String(selected.name ?? '')}`}>
          <DataTable
            columns={[{ key: 'key', label: 'Field' }, { key: 'value', label: 'Value' }]}
            data={Object.entries(selected).map(([k, v]) => ({
              key: k,
              value: v == null ? '' : typeof v === 'object' ? pretty(v) : String(v)
            }))}
          />
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="ghost" onClick={() => retry(Number(selected.id))} disabled={busy}>Retry</button>
            <button className="ghost" onClick={() => cancel(Number(selected.id))} disabled={busy}>Cancel</button>
          </div>
        </Panel>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Finding de-duplication: group by asset/service/class/title, merge into keeper.
// ---------------------------------------------------------------------------
export function DedupeScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { activeProgramId } = useAppStore()
  const { notify } = useNotifyStore()
  const [groups, setGroups] = useState<DupGroup[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const q = activeProgramId != null ? `?program_id=${activeProgramId}&limit=1000` : '?limit=1000'
      const r = await guiGet(`/gui/findings/duplicates${q}`)
      setGroups(Array.isArray(r?.groups) ? r.groups : [])
    } catch {
      setGroups([])
    } finally {
      setLoading(false)
    }
  }, [guiGet, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const merge = async (group: { findings?: FindingRow[] }, keepId: number) => {
    const dupIds = (group.findings ?? []).map((f) => f.id).filter((id) => id !== keepId)
    if (dupIds.length === 0) return
    if (!window.confirm(`Merge ${dupIds.length} duplicate(s) into finding ${keepId}? Duplicates will be marked duplicate_of ${keepId}.`)) return
    setBusy(true)
    try {
      const r = await guiPost('/gui/findings/merge', { keep_id: keepId, duplicate_ids: dupIds })
      if (r?.status === 'ok') {
        notify('success', 'Dedupe', `Merged ${(r.merged ?? []).length} finding(s) into ${keepId}`)
        await load()
      } else {
        notify('error', 'Dedupe', r?.error || 'Merge failed')
      }
    } catch (e) {
      notify('error', 'Dedupe', (e as Error)?.message || 'Merge failed')
    } finally {
      setBusy(false)
    }
  }

  const dupCount = groups.reduce((n, g) => n + Math.max(0, (g.count ?? 0) - 1), 0)

  return (
    <div>
      <PageHeader
        title="Finding De-duplication"
        description="Findings sharing asset, service, class and title. Choosing a keeper marks the rest as duplicates of it."
        meta={<div>Groups: {groups.length} · Extra duplicates: {dupCount}</div>}
      />
      {loading && <div>Loading duplicates…</div>}
      {!loading && groups.length === 0 && (
        <Panel title="No Duplicates">
          <div>No duplicate finding groups in the active program.</div>
        </Panel>
      )}
      {groups.map((g, gi) => (
        <Panel
          key={gi}
          title={`${g.asset || '(no asset)'} · ${g.service || ''} · ${g.class || ''} — ${g.title || ''}`}
          subtitle={`${g.count} findings`}
        >
          <DataTable
            columns={[
              { key: 'id', label: 'ID' },
              { key: 'severity', label: 'Severity' },
              { key: 'status', label: 'Status' },
              { key: 'created_at', label: 'Created' },
              { key: 'duplicate_of', label: 'Duplicate Of' },
              { key: 'actions', label: '' }
            ]}
            data={(g.findings ?? []).map((f: FindingRow) => ({
              ...f,
              duplicate_of: f.duplicate_of ?? '',
              actions: <button className="ghost" onClick={() => merge(g, f.id)} disabled={busy}>Keep This One</button>
            }))}
          />
        </Panel>
      ))}
    </div>
  )
}
