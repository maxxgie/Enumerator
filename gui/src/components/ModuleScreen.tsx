import { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { getModule } from '../data/navigation'
import type { Column } from '../data/navigation'
import { ModuleTabs } from './ModuleTabs'
import { SubTabs } from './SubTabs'
import { Metrics } from './Metrics'
import { DataTable } from './DataTable'
import { Panel } from './Panel'
import { PageHeader } from './PageHeader'
import { ScopeEditor } from './ScopeEditor'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'

interface ModuleScreenProps {
  moduleId: string
  subtabId?: string
  mainTabId: string
  refreshKey?: number
}

export function ModuleScreen({ moduleId, subtabId, mainTabId, refreshKey = 0 }: ModuleScreenProps) {
  const module = getModule(moduleId)
  const navigate = useNavigate()
  const [activeSubtab, setActiveSubtab] = useState(subtabId || module?.subtabs[0]?.id || '')
  const [data, setData] = useState<Record<string, any[]>>({})
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState(false)
  const [selected, setSelected] = useState<Record<string, any> | null>(null)
  const [page, setPage] = useState(0)
  const [history, setHistory] = useState<any[]>([])
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const activeProgramName = useAppStore((s) => s.activeProgramName)
  const { fetchModuleData, runModuleAction, getProgramHistory, getJob } = useApi()
  const { notify } = useNotifyStore()
  const PAGE_SIZE = 25

  useEffect(() => {
    if (module?.subtabs.length) {
      setActiveSubtab(subtabId || module.subtabs[0].id)
    }
  }, [module, subtabId])

  useEffect(() => {
    if (activeSubtab && module) {
      loadData(activeSubtab)
    }
  }, [activeSubtab, module, activeProgramId, refreshKey])

  // Reset pagination whenever the subtab or its data changes.
  useEffect(() => { setPage(0) }, [activeSubtab, activeProgramId, refreshKey])

  // Load the active project's real history for the History panel.
  useEffect(() => {
    let cancelled = false
    if (activeProgramId == null) { setHistory([]); return }
    getProgramHistory(activeProgramId)
      .then((rows) => { if (!cancelled) setHistory(rows) })
      .catch(() => { if (!cancelled) setHistory([]) })
    return () => { cancelled = true }
  }, [activeProgramId, getProgramHistory, refreshKey])

  // Live updates: refetch the active subtab when the backend broadcasts a change.
  const activeSubtabRef = useRef(activeSubtab)
  useEffect(() => { activeSubtabRef.current = activeSubtab }, [activeSubtab])
  useEffect(() => {
    let ws: WebSocket | null = null
    try {
      ws = new WebSocket(`ws://${window.location.host}/ws`)
      ws.onmessage = (e) => {
        try {
          const msg = JSON.parse(e.data)
          if (msg && msg.type && !['connected', 'pong'].includes(msg.type)) {
            loadData(activeSubtabRef.current)
          }
        } catch { /* ignore non-JSON */ }
      }
    } catch { /* WebSocket unavailable */ }
    return () => { if (ws) ws.close() }
  }, [])

  const loadData = async (subtabId: string) => {
    setLoading(true)
    try {
      const result = await fetchModuleData(moduleId, subtabId, activeProgramId)
      let rows = Array.isArray(result.rows) ? result.rows : []
      // Only synthesize sample rows when the backend is unreachable (offline demo).
      if (!result.live && rows.length === 0) {
        const sub = module?.subtabs.find(s => s.id === subtabId)
        rows = sub?.columns.length ? buildSampleRows(sub.columns) : []
      }
      setData(prev => ({ ...prev, [subtabId]: rows }))
    } catch (error) {
      console.error('Failed to load data:', error)
      setData(prev => ({ ...prev, [subtabId]: [] }))
    } finally {
      setLoading(false)
    }
  }

  const selectSubtab = (id: string) => {
    setSelected(null)
    setActiveSubtab(id)
    navigate(`/${mainTabId}/${moduleId}/${id}`)
  }

  const selectModule = (id: string) => {
    setSelected(null)
    navigate(`/${mainTabId}/${id}`)
  }

  const handleRun = async () => {
    if (!module?.primary_action) return
    setRunning(true)
    try {
      const res = await runModuleAction(moduleId, module.primary_action, activeProgramId)
      if (res?.status === 'ok' && res.background && res.job_id != null) {
        notify('info', module.primary_action, `${module.label}: ${module.primary_action} queued (job #${res.job_id})`)
        const final = await pollJob(res.job_id)
        if (final === 'completed' || final === 'done') {
          notify('success', module.primary_action, `${module.label}: ${module.primary_action} completed for ${activeProgramName || 'project'}`)
        } else if (final === 'failed') {
          notify('error', module.primary_action, `${module.label}: ${module.primary_action} failed`)
        } else {
          notify('warning', module.primary_action, `${module.label}: ${module.primary_action} cancelled`)
        }
      } else if (res?.status === 'ok') {
        notify('success', module.primary_action, `${module.label}: ${module.primary_action} completed for ${activeProgramName || 'project'}`)
      } else if (res?.status === 'unsupported') {
        notify('warning', module.primary_action, `${module.label}: no runnable action is configured on the backend`)
      } else {
        notify('error', module.primary_action, `${module.label}: action failed (HTTP ${res?.http_status ?? res?.error ?? 'error'})`)
      }
      await loadData(activeSubtab)
    } catch (e: any) {
      notify('error', module.primary_action, e?.message || 'Action failed')
    } finally {
      setRunning(false)
    }
  }

  // Poll a background job until it reaches a terminal state.
  const pollJob = async (jobId: number): Promise<string> => {
    const terminal = ['done', 'completed', 'failed', 'cancelled']
    for (let i = 0; i < 150; i++) {
      await new Promise((r) => setTimeout(r, 2000))
      try {
        const r = await getJob(jobId)
        const job = r?.job
        if (job && terminal.includes(job.status)) return job.status
      } catch { /* transient */ }
    }
    return 'running'
  }

  if (!module) {
    return <div className="panel-b">Module not found: {moduleId}</div>
  }

  const currentSubtab = module.subtabs.find(s => s.id === activeSubtab)
  const subtabData = Array.isArray(data[activeSubtab]) ? data[activeSubtab] : []
  const pageCount = Math.max(1, Math.ceil(subtabData.length / PAGE_SIZE))
  const pagedRows = subtabData.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)

  return (
    <div>
      <PageHeader
        title={module.label}
        description={module.description}
        meta={
          <>
            <div>Program: {activeProgramName || '—'}</div>
            <div>Last updated: {new Date().toLocaleString()}</div>
          </>
        }
      />

      {module.subtabs.length >= 1 && (
        <SubTabs
          subtabs={module.subtabs}
          activeId={activeSubtab}
          onChange={selectSubtab}
        />
      )}

      <ModuleTabs
        mainTabId={mainTabId}
        activeModule={moduleId}
        onModuleChange={selectModule}
      />

      {module.metrics.length > 0 && <Metrics metrics={module.metrics} />}

      {moduleId === 'target' && (
        <ScopeEditor onRefresh={() => loadData(activeSubtab)} />
      )}

      <div className="panel">
        <div className="panel-h">
          <span>Configuration</span>
          {module.primary_action && (
            <button className="primary" disabled={running} onClick={handleRun}>
              {running ? 'Running…' : module.primary_action}
            </button>
          )}
        </div>
        <div className="panel-b">
          <div className="kv">
            <div>Scope</div><div>{activeProgramName || 'No project selected'}</div>
            <div>Auth</div><div>None configured</div>
            <div>Rate Limit</div><div>10 req/s per host</div>
            <div>Workers</div><div>4 active</div>
          </div>
        </div>
      </div>

      {currentSubtab && (
        <div className="panel">
          <div className="panel-h">
            <span>{currentSubtab.label}</span>
            <span className="tag">{subtabData.length} rows</span>
          </div>
          <div className="panel-b">
            <DataTable
              columns={currentSubtab.columns}
              data={pagedRows}
              loading={loading}
              onRowClick={(row) => setSelected(row)}
            />
            <div className="rowfoot">
              <span>Showing {subtabData.length} rows</span>
              <div className="pager">
                <button className="ghost" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>‹</button>
                <span>{page + 1}</span>
                <button className="ghost" disabled={page >= pageCount - 1} onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}>›</button>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="split2">
        <Panel title="Details" subtitle={selected ? 'Selected row' : 'Select a row to view details'}>
          <div className="kv" style={{ fontSize: '11px' }}>
            {selected ? Object.entries(selected).map(([k, v]) => (
              <RowDetail key={k} label={k} value={v} />
            )) : <><div>No row selected</div><div>Click a row in the table above</div></>}
          </div>
        </Panel>
        <Panel title="Evidence" subtitle="Supporting evidence for selected finding">
          <div className="kv" style={{ fontSize: '11px' }}>
            {selected ? <><div>Evidence</div><div>{selected.evidence ?? selected.description ?? 'No evidence field on this record'}</div></> : <><div>No evidence</div><div>Select a finding to view evidence</div></>}
          </div>
        </Panel>
      </div>

      <div className="section-title">History</div>
      <DataTable
        columns={[
          { key: 'timestamp', label: 'Time' },
          { key: 'action', label: 'Action' },
          { key: 'user', label: 'User' },
          { key: 'details', label: 'Details' }
        ]}
        data={history.length ? history : [{ timestamp: '—', action: 'No history', user: '', details: 'No recorded history for this project' }]}
        loading={false}
      />
    </div>
  )
}

function RowDetail({ label, value }: { label: string; value: any }) {
  const text = value === null || value === undefined ? '(empty)' : typeof value === 'object' ? JSON.stringify(value) : String(value)
  return <><div>{label}</div><div>{text}</div></>
}

function buildSampleRows(columns: Column[]): Record<string, string>[] {
  return [1, 2, 3].map((n) => {
    const row: Record<string, string> = {}
    for (const col of columns) {
      row[col.key] = `Sample ${col.label} ${n}`
    }
    return row
  })
}