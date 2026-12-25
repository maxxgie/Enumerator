import { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { getModule } from '../data/navigation'
import type { Column, Subtab } from '../data/navigation'
import { SubTabs } from './SubTabs'
import { Metrics } from './Metrics'
import { DataTable } from './DataTable'
import { addRecentItem } from './RecentItems'
import { Panel } from './Panel'
import { PageHeader } from './PageHeader'
import { ScopeEditor } from './ScopeEditor'
import { UsersScreen } from './UsersScreen'
import { AuthorizationPanel } from './AuthorizationPanel'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
interface ModuleScreenProps {
  moduleId: string
  subtabId?: string
  mainTabId: string
  refreshKey?: number
  instanceId?: string
}
type RowData = Record<string, unknown>

interface ModuleMeta {
  subtabs?: Array<{ id: string; label: string }>
  start?: { label?: string } | null
  cards?: Array<{ label: string; value: number | string }>
  status?: { state?: string; progress?: number; jobs_running?: number; task_id?: number | string }
  config?: { target?: string; scope?: string; depth?: string | number; timeout?: string | number; concurrency?: string | number }
  description?: string
  history?: RowData[]
  evidence?: RowData[]
  [k: string]: unknown
}

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback
}

const PAGE_SIZE = 25
const TERMINAL = ['done', 'completed', 'failed', 'cancelled', 'dead']
export function ModuleScreen({ moduleId, subtabId, mainTabId, refreshKey = 0, instanceId = "default" }: ModuleScreenProps) {
  const module = getModule(moduleId)
  const navigate = useNavigate()
  const [meta, setMeta] = useState<ModuleMeta | null>(null)
  const [activeSubtab, setActiveSubtab] = useState(subtabId || module?.subtabs[0]?.id || '')
  const [rows, setRows] = useState<RowData[]>([])
  const [graphData, setGraphData] = useState<{ nodes?: unknown[]; edges?: unknown[] } | null>(null)
  const [columns, setColumns] = useState<Column[]>([])
  const [emptyText, setEmptyText] = useState('')
  const [loading, setLoading] = useState(false)
  const searchKey = `module.search.${instanceId}.${moduleId}.${subtabId || ''}`
  const savedFiltersKey = `module.savedfilters.${instanceId}.${moduleId}`
  const [savedFilters, setSavedFilters] = useState<{ name: string; search: string; sortColumn?: string | null; sortDirection?: 'asc' | 'desc' }[]>(() => {
    try { const raw = localStorage.getItem(savedFiltersKey); return raw ? JSON.parse(raw) : [] } catch { return [] }
  })
  const [showSaveFilter, setShowSaveFilter] = useState(false)
  const [filterName, setFilterName] = useState('')
  const autoRefreshKey = `module.autorefresh.${moduleId}`
  const [autoRefresh, setAutoRefresh] = useState(() => {
    try { return localStorage.getItem(autoRefreshKey) === 'true' } catch { return false }
  })
  const [search, setSearch] = useState(() => {
    try { return localStorage.getItem(searchKey) || '' } catch { return '' }
  })
  const [loadError, setLoadError] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const [selected, setSelected] = useState<RowData | null>(null)
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE)
  const [tableResetKey, setTableResetKey] = useState(0)
  const [undoStack, setUndoStack] = useState<Array<{ action: string; rows: Array<Record<string, unknown>>; prevStatus: string }>>([])
  const sentinelRef = useRef<HTMLDivElement>(null)

  const [actionBusy, setActionBusy] = useState(false)
  const [showNewProject, setShowNewProject] = useState(false)
  const [reconMode, setReconMode] = useState<'passive' | 'active' | 'full'>('passive')
  const [authorized, setAuthorized] = useState(false)
  const [newName, setNewName] = useState('')
  const [newPlatform, setNewPlatform] = useState('private')
  const [newUrl, setNewUrl] = useState('')
  const [showNewTarget, setShowNewTarget] = useState(false)
  const [targetValue, setTargetValue] = useState('')
  const [targetType, setTargetType] = useState('domain')
  const [targetCriticality, setTargetCriticality] = useState('3')
  const [targetOwner, setTargetOwner] = useState('')
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const activeProgramName = useAppStore((s) => s.activeProgramName)
  const { fetchModuleData, fetchModuleMeta, runModuleAction, getJob, createProgram, platformCall } = useApi()
  const { notify } = useNotifyStore()
  // Sub-tabs: the backend registry is authoritative; navigation.ts supplies the
  // labels/columns for screens the web build knows about.
  const navSubtabs: Subtab[] = module?.subtabs || []
  const backendSubtabs: Array<{ id: string; label: string }> =
    Array.isArray(meta?.subtabs) ? meta.subtabs : []
  const subtabs: Subtab[] = backendSubtabs.length
    ? backendSubtabs.map((s) => {
        const known = navSubtabs.find((n) => n.id === s.id)
        return { id: s.id, label: s.label || known?.label || s.id, columns: known?.columns || [] }
      })
    : navSubtabs
  useEffect(() => {
    let cancelled = false
    if (!module) return
    fetchModuleMeta(moduleId, activeProgramId).then((m) => {
      if (!cancelled) setMeta(m)
    })
    return () => { cancelled = true }
  }, [moduleId, activeProgramId, refreshKey, fetchModuleMeta, module])
  // Keep the active sub-tab valid once the backend's list arrives.
  useEffect(() => {
    if (!subtabs.length) return
    if (subtabs.some((s) => s.id === activeSubtab)) return
    const wanted = subtabId && subtabs.some((s) => s.id === subtabId) ? subtabId : subtabs[0].id
    setActiveSubtab(wanted)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [meta, moduleId])
  // The component instance is reused across modules: reset the sub-tab on
  // module change, then follow URL changes (back/forward, deep links,
  // restored navigation memory) so the bar and panel never desync.
  useEffect(() => {
    const navSubs = module?.subtabs || []
    setActiveSubtab(subtabId && navSubs.some((s) => s.id === subtabId) ? subtabId : navSubs[0]?.id || '')
    // Never render the previous module's backend meta/subtabs under a new
    // module: fall back to this module's navigation subtabs until its own
    // meta arrives.
    setMeta(null)
    setRows([])
    setSearch('')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [moduleId])
  useEffect(() => {
    if (subtabId && subtabId !== activeSubtab && subtabs.some((s) => s.id === subtabId)) {
      setActiveSubtab(subtabId)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subtabId, moduleId])
  const saveFilter = () => {
    if (!filterName.trim()) return
    // Capture current sort state from the DataTable's persisted localStorage
    let sortColumn: string | null = null
    let sortDirection: 'asc' | 'desc' = 'asc'
    try {
      const dtKey = `datatable.${window.location.pathname}`
      const raw = localStorage.getItem(dtKey)
      if (raw) {
        const parsed = JSON.parse(raw)
        sortColumn = parsed?.sortColumn ?? null
        sortDirection = parsed?.sortDirection === 'desc' ? 'desc' : 'asc'
      }
    } catch { /* ignore */ }
    const next = [...savedFilters.filter((f) => f.name !== filterName.trim()), { name: filterName.trim(), search, sortColumn, sortDirection }]
    setSavedFilters(next)
    try { localStorage.setItem(savedFiltersKey, JSON.stringify(next)) } catch { /* ignore */ }
    setShowSaveFilter(false)
    setFilterName('')
  }
  const loadFilter = (f: { name: string; search: string; sortColumn?: string | null; sortDirection?: 'asc' | 'desc' }) => {
    setSearch(f.search)
    try { localStorage.setItem(searchKey, f.search) } catch { /* ignore */ }
    // Restore sort state into the DataTable's persisted localStorage
    try {
      const dtKey = `datatable.${window.location.pathname}`
      const raw = localStorage.getItem(dtKey)
      const parsed = raw ? JSON.parse(raw) : {}
      const next = { ...parsed, sortColumn: f.sortColumn ?? null, sortDirection: f.sortDirection === 'desc' ? 'desc' : 'asc' }
      localStorage.setItem(dtKey, JSON.stringify(next))
    } catch { /* ignore */ }
    setTableResetKey((k) => k + 1)
  }
  const undoLastAction = async () => {
    const last = undoStack[undoStack.length - 1]
    if (!last) return
    setActionBusy(true)
    try {
      const target = last.action === 'delete' ? 'open' : 'open'
      const results = await Promise.allSettled(last.rows.map((r) => {
        const id = r.id
        if (id == null) return Promise.resolve()
        return platformCall('POST', `/platform/findings/database/${id}/transition`, { body: { target, note: `Undo ${last.action}` } })
      }))
      const ok = results.filter((r) => r.status === 'fulfilled').length
      notify('success', 'Findings', `Undid ${last.action}: restored ${ok} finding(s)`)
      setUndoStack((prev) => prev.slice(0, -1))
      window.dispatchEvent(new CustomEvent('refresh-data'))
    } catch (e) {
      notify('error', 'Findings', errorText(e, 'Failed to undo'))
    } finally {
      setActionBusy(false)
    }
  }
  const deleteFilter = (name: string) => {
    const next = savedFilters.filter((f) => f.name !== name)
    setSavedFilters(next)
    try { localStorage.setItem(savedFiltersKey, JSON.stringify(next)) } catch { /* ignore */ }
  }
  const loadSeq = useRef(0)
  const loadData = async (id: string) => {
    if (!id) return
    const seq = ++loadSeq.current
    setLoading(true)
    setLoadError(null)
    try {
      const result = await fetchModuleData(moduleId, id, activeProgramId)
      // A later load (for example another sub-tab clicked while this request
      // was in flight) owns the panel; drop the stale response.
      if (seq !== loadSeq.current) return
      setRows(result.rows)
      setColumns(
        (result.columns as unknown[]).map((c: unknown) =>
          Array.isArray(c) ? { key: String(c[0]), label: String(c[1]) } : (c as Column)
        )
      )
      setEmptyText(result.empty || '')
      setGraphData(result.graph || null)
      if (!result.live) setLoadError(result.error || 'Backend unreachable')
      else if (result.error) setLoadError(result.error)
    } catch (e) {
      if (seq !== loadSeq.current) return
      setRows([])
      setLoadError(errorText(e, 'Failed to load rows'))
    } finally {
      if (seq === loadSeq.current) setLoading(false)
    }
  }
  useEffect(() => {
    if (activeSubtab && module) loadData(activeSubtab)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSubtab, moduleId, activeProgramId, refreshKey])

  // Auto-refresh: poll the active sub-tab when enabled.
  useEffect(() => {
    if (!autoRefresh || !activeSubtab) return
    const interval = setInterval(() => {
      loadData(activeSubtab)
    }, 5000)
    return () => clearInterval(interval)
  }, [autoRefresh, activeSubtab, moduleId, activeProgramId])

  // Listen for refresh-data events for live updates.
  useEffect(() => {
    const handler = () => { if (activeSubtab) loadData(activeSubtab) }
    window.addEventListener('refresh-data', handler)
    return () => window.removeEventListener('refresh-data', handler)
  }, [activeSubtab, moduleId, activeProgramId])
  useEffect(() => { setSelected(null); setVisibleCount(PAGE_SIZE); try { setSearch(localStorage.getItem(`module.search.${moduleId}.${activeSubtab || ''}`) || '') } catch { setSearch('') } }, [activeSubtab, activeProgramId, refreshKey])
  // Persist autoRefresh setting.
  useEffect(() => {
    try { localStorage.setItem(autoRefreshKey, String(autoRefresh)) } catch { /* ignore */ }
  }, [autoRefresh, autoRefreshKey])

  // Listen for command palette toggle-auto-refresh event.
  useEffect(() => {
    const handler = () => setAutoRefresh((v) => !v)
    window.addEventListener('toggle-auto-refresh', handler)
    return () => window.removeEventListener('toggle-auto-refresh', handler)
  }, [])

  // Live updates: refetch the active sub-tab when the backend broadcasts a change.
  const activeSubtabRef = useRef(activeSubtab)
  useEffect(() => { activeSubtabRef.current = activeSubtab }, [activeSubtab])
  useEffect(() => {
    let ws: WebSocket | null = null
    let closed = false
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
    const connect = () => {
      if (closed) return
      try {
        ws = new WebSocket(`${proto}://${window.location.host}/ws`)
        ws.onmessage = (e) => {
          try {
            const msg = JSON.parse(e.data)
            if (msg && msg.type && !['connected', 'pong'].includes(msg.type)) {
              // Only refresh when the broadcast is relevant to this module/subtab.
              // Unrelated task/job broadcasts (e.g. another module finishing) must
              // not trigger a full re-fetch of the active subtab's data.
              const isTaskForThisModule =
                msg.type === 'task' &&
                typeof msg.data?.name === 'string' &&
                msg.data.name.includes(moduleId)
              const isJobForThisRoot =
                msg.type === 'job' &&
                typeof msg.data?.root === 'string' &&
                msg.data.root === (config.target || '')
              if (isTaskForThisModule || isJobForThisRoot) {
                loadData(activeSubtabRef.current)
              }
            }
          } catch { /* ignore non-JSON */ }
        }
        ws.onclose = () => {
          if (!closed) reconnectTimer = setTimeout(connect, 3000)
        }
      } catch { /* WebSocket unavailable */ }
    }
    connect()
    return () => {
      closed = true
      if (reconnectTimer) clearTimeout(reconnectTimer)
      if (ws) ws.close()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  if (!module) {
    return <div className="panel-b">Module not found: {moduleId}</div>
  }
  if (moduleId === 'users') {
    return <UsersScreen />
  }
  const selectSubtab = (id: string) => {
    setSelected(null)
    setActiveSubtab(id)
    navigate(`/${mainTabId}/${moduleId}/${id}`)
  }
  const runLabel: string | null = meta?.start?.label || module.primary_action || null
  const canRun = Boolean(meta?.start) || (meta === null && Boolean(module.primary_action))
  // Run an action, optionally targeting a different module and/or passing a
  // recon mode (passive/active/full). Used by the Recon mode selector and the
  // per-subtab run buttons.
  const runAction = async (runModuleId: string, label: string, extra?: Record<string, unknown>) => {
    const reqMode = extra?.mode
    if (runModuleId === 'recon' && (reqMode === 'active' || reqMode === 'full') && !authorized) {
      notify('warning', label, 'Authorize the target root first — use the Active-scan authorization panel below.')
      return
    }
    setRunning(true)
    try {
      const res = await runModuleAction(runModuleId, label, activeProgramId, extra)
      if (res?.status === 'ok' && res.background && res.job_id != null) {
        notify('info', label, `${module.label}: queued (task #${res.job_id})`)
        const final = await pollJob(res.job_id)
        if (final === 'completed' || final === 'done') {
          notify('success', label, `${module.label}: finished for ${activeProgramName || 'project'}`)
        } else if (final === 'failed' || final === 'dead') {
          notify('error', label, `${module.label}: failed — see the task log`)
        } else if (final === 'cancelled') {
          notify('warning', label, `${module.label}: cancelled`)
        } else {
          notify('info', label, `${module.label}: still running in the background`)
        }
      } else if (res?.status === 'ok') {
        notify('success', label, `${module.label}: completed`)
      } else if (res?.status === 'unsupported') {
        notify('warning', label, `${module.label}: ${res?.error || 'no runnable action configured'}`)
      } else {
        notify('error', label, res?.error || `Action failed (HTTP ${res?.http_status ?? 'error'})`)
      }
      const next = await fetchModuleMeta(moduleId, activeProgramId)
      setMeta(next)
      await loadData(activeSubtab)
    } catch (e) {
      notify('error', label, errorText(e, 'Action failed'))
    } finally {
      setRunning(false)
    }
  }
  const handleRun = () => {
    if (!runLabel) return
    void runAction(moduleId, runLabel)
  }
  // Poll a queued module run until it reaches a terminal state.
  const pollJob = async (jobId: number): Promise<string> => {
    for (let i = 0; i < 150; i++) {
      await new Promise((r) => setTimeout(r, 2000))
      try {
        const r = await getJob(jobId)
        const job = r?.job
        if (job && TERMINAL.includes(job.status)) return job.status
      } catch { /* transient */ }
    }
    return 'running'
  }
  const handleCreateTarget = async () => {
    if (activeProgramId == null) { notify('error', 'New Target', 'Select a project first'); return }
    if (!targetValue.trim()) { notify('error', 'New Target', 'Target value required'); return }
    setActionBusy(true)
    try {
      const res = await platformCall('POST', '/targets', {
        body: {
          program_id: activeProgramId,
          value: targetValue.trim(),
          type: targetType,
          owner: targetOwner.trim(),
          criticality: Number(targetCriticality) || 0,
          metadata: {},
        },
      })
      const body = (res?.result && typeof res.result === 'object') ? res.result : res
      if ((res?.status === 'ok' || res?.http_status < 400) && !(body && body.status === 'error')) {
        notify('success', 'New Target', `Registered ${targetValue.trim()}`)
        setTargetValue(''); setTargetOwner(''); setShowNewTarget(false)
        await loadData(activeSubtab)
      } else {
        notify('error', 'New Target', String(body?.error || res?.error || 'Failed to register target'))
      }
    } catch (e) {
      notify('error', 'New Target', errorText(e, 'Failed to register target'))
    } finally { setActionBusy(false) }
  }
  const handleCreateProgram = async () => {
    if (!newName.trim()) { notify('error', 'New Project', 'Project name required'); return }
    setActionBusy(true)
    try {
      const res = await createProgram({ name: newName.trim(), platform: newPlatform, url: newUrl.trim() })
      const created = res?.result
      setNewName(''); setNewUrl(''); setShowNewProject(false)
      if (created?.id) useAppStore.getState().setActiveProgram(created.id, created.name)
      notify('success', 'New Project', `Created ${created?.name || newName}`)
      await loadData(activeSubtab)
    } catch (e) {
      notify('error', 'New Project', errorText(e, 'Failed to create project'))
    } finally { setActionBusy(false) }
  }
  const currentSubtab = subtabs.find((s) => s.id === activeSubtab)
  const tableColumns: Column[] = columns.length ? columns : (currentSubtab?.columns || [])
  const needle = search.trim().toLowerCase()
  const filteredRows = needle
    ? rows.filter((row) => Object.values(row).some((value) => {
        const text = value !== null && typeof value === 'object'
          ? JSON.stringify(value)
          : String(value ?? '')
        return text.toLowerCase().includes(needle)
      }))
    : rows
  const hasFindingIds = filteredRows.length > 0 && filteredRows.every((row: any) => typeof row?.id === 'number')

  const visibleRows = filteredRows.slice(0, visibleCount)

  // Infinite scroll: load more rows as sentinel scrolls into view
  // Use a ref to track the observer so it isn't recreated on every render.
  const observerRef = useRef<IntersectionObserver | null>(null)
  useEffect(() => {
    // Clean up existing observer if it exists
    if (observerRef.current) {
      observerRef.current.disconnect()
    }
    observerRef.current = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting && visibleCount < filteredRows.length) {
        setVisibleCount((v) => Math.min(v + PAGE_SIZE, filteredRows.length))
      }
    }, { rootMargin: '200px' })
    if (sentinelRef.current) {
      observerRef.current.observe(sentinelRef.current)
    }
    return () => {
      if (observerRef.current) {
        observerRef.current.disconnect()
        observerRef.current = null
      }
    }
  }, [visibleCount])
  // Cards come only from the live backend payload. Never fall back to the
  // static navigation metrics, which would display placeholder numbers as
  // real data when the backend has no cards (or is unreachable).
  const cards: Array<{ label: string; value: number | string }> =
    Array.isArray(meta?.cards) ? meta.cards : []
  const status = meta?.status || {}
  const config = meta?.config || {}
  const history: RowData[] = Array.isArray(meta?.history) ? meta.history : []
  const evidence: RowData[] = Array.isArray(meta?.evidence) ? meta.evidence : []
  return (
    <div>
      <PageHeader
        title={module.label}
        description={meta?.description || module.description}
        meta={
          <>
            <div>Program: {activeProgramName || '—'}</div>
            <div>Target: {config.target || '—'}</div>
          </>
        }
      />
      {subtabs.length > 0 && (
        <SubTabs subtabs={subtabs} activeId={activeSubtab} onChange={selectSubtab} moduleId={moduleId} />
      )}
      {cards.length > 0 && <Metrics metrics={cards} />}
      {moduleId === 'target' && activeSubtab === 'scope' && <ScopeEditor onRefresh={() => loadData(activeSubtab)} />}
      {loadError && (
        <div className="panel" role="alert">
          <div className="panel-h"><span>Backend</span><span className="tag">error</span></div>
          <div className="panel-b">
            <div className="kv">
              <div>Message</div><div>{loadError}</div>
              <div>Module</div><div>{moduleId} / {activeSubtab}</div>
            </div>
          </div>
        </div>
      )}
      <div className="panel">
        <div className="panel-h">
          <span>Configuration</span>
          {moduleId === 'recon' && (
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <select value={reconMode} onChange={(e) => setReconMode(e.target.value as 'passive' | 'active' | 'full')}>
                <option value="passive">Passive</option>
                <option value="active">Active</option>
                <option value="full">Full</option>
              </select>
              <button className="primary" disabled={running} onClick={() => runAction('recon', `Run Recon (${reconMode})`, { mode: reconMode })}>
                {running ? 'Running…' : `Run ${reconMode}`}
              </button>
              <button className="ghost" disabled={running} onClick={() => runAction('recon', 'Run Active Discovery', { mode: 'active' })}>
                Run Active Discovery
              </button>
              <button className="ghost" disabled={running} onClick={() => runAction('recon', 'Run Active (All Domains)', { mode: 'active', all_roots: true })}>
                Run Active (All Domains)
              </button>
              <button className="ghost" disabled={running} onClick={() => runAction('recon', 'Run Full (All Domains)', { mode: 'full', all_roots: true })}>
                Run Full (All Domains)
              </button>
            </div>
          )}
          {runLabel && moduleId !== 'recon' && (
            <button className="primary" disabled={running || !canRun} onClick={handleRun}>
              {running ? 'Running…' : runLabel}
            </button>
          )}
        </div>
        <div className="panel-b">
          <div className="kv">
            <div>Scope</div><div>{config.scope || activeProgramName || 'all in scope'}</div>
            <div>Depth</div><div>{config.depth ?? '—'}</div>
            <div>Timeout</div><div>{config.timeout ?? '—'}</div>
            <div>Concurrency</div><div>{config.concurrency ?? '—'}</div>
            <div>State</div><div>{status.state || 'idle'}</div>
            <div>Progress</div><div>{Math.round(status.progress || 0)}%</div>
            <div>Jobs running</div><div>{status.jobs_running ?? 0}</div>
            <div>Task</div><div>{status.task_id ?? '—'}</div>
          </div>
        </div>
      </div>
      {moduleId === 'recon' && (
        <AuthorizationPanel programId={activeProgramId} onStatus={setAuthorized} />
      )}
      {currentSubtab && (
        <div className="panel">
          <div className="panel-h">
            <span>{currentSubtab.label}</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              {moduleId === 'target' && activeSubtab === 'programs' && (
                <button className="primary" disabled={actionBusy} onClick={() => setShowNewProject((v) => !v)}>
                  {showNewProject ? 'Cancel' : 'New Project'}
                </button>
              )}
              {moduleId === 'target' && activeSubtab === 'targets' && (
                <button className="primary" disabled={actionBusy} onClick={() => setShowNewTarget((v) => !v)}>
                  {showNewTarget ? 'Cancel' : 'Add Target'}
                </button>
              )}
              {moduleId === 'target' && activeSubtab === 'targets' && runLabel && (
                <button className="ghost" disabled={running || !canRun} onClick={handleRun}>
                  {running ? 'Running…' : runLabel}
                </button>
              )}
              {moduleId === 'recon' && activeSubtab === 'tech' && (
                <button className="primary" disabled={running} onClick={() => runAction('technologies', 'Run Technologies')}>
                  Run Technologies
                </button>
              )}
              {moduleId === 'dns' && activeSubtab === 'records' && (
                <button className="primary" disabled={running} onClick={() => runAction('dns', 'Run DNS')}>
                  Run DNS
                </button>
              )}
              {moduleId === 'recon' && activeSubtab === 'dns' && (
                <button className="primary" disabled={running} onClick={() => runAction('dns', 'Run DNS')}>
                  Run DNS
                </button>
              )}
              {moduleId === 'recon' && activeSubtab === 'active' && (
                <button className="primary" disabled={running} onClick={() => runAction('recon', `Run Active Discovery`, { mode: 'active' })}>
                  Run Active Discovery
                </button>
              )}
              {moduleId === 'recon' && (activeSubtab === 'certs' || activeSubtab === 'subdomains' || activeSubtab === 'passive') && (
                <button className="primary" disabled={running} onClick={() => runAction('recon', `Run Recon (${reconMode})`, { mode: reconMode })}>
                  Run Recon
                </button>
              )}
              <input
                value={search}
                onChange={(e) => { setSearch(e.target.value); setVisibleCount(PAGE_SIZE); try { localStorage.setItem(searchKey, e.target.value) } catch { /* ignore */ } }}
                placeholder="Filter rows (source, check, URL...)"
                aria-label="Filter rows"
                style={{ width: 200 }}
              />
              <button className="ghost" disabled={loading} onClick={() => loadData(activeSubtab)}>Refresh</button>
              <button className="ghost" onClick={() => setShowSaveFilter(true)}>Save Filter</button>
              {undoStack.length > 0 && (
                <button className="ghost" disabled={actionBusy} onClick={undoLastAction} title="Undo last destructive batch action">
                  Undo ({undoStack.length})
                </button>
              )}
              {savedFilters.length > 0 && (
                <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                  <select onChange={(e) => { const f = savedFilters.find((x) => x.name === e.target.value); if (f) loadFilter(f); e.target.value = '' }} defaultValue="">
                    <option value="" disabled>Load filter...</option>
                    {savedFilters.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                  </select>
                  <select onChange={(e) => { if (e.target.value) { deleteFilter(e.target.value); e.target.value = '' } }} defaultValue="" title="Delete a saved filter">
                    <option value="" disabled>Delete filter...</option>
                    {savedFilters.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                  </select>
                </span>
              )}
              {showSaveFilter && (
                <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                  <input value={filterName} onChange={(e) => setFilterName(e.target.value)} placeholder="Filter name" style={{ width: 120 }} onKeyDown={(e) => { if (e.key === 'Enter') saveFilter(); if (e.key === 'Escape') setShowSaveFilter(false) }} />
                  <button className="ghost" onClick={saveFilter}>OK</button>
                  <button className="ghost" onClick={() => setShowSaveFilter(false)}>Cancel</button>
                </span>
              )}
              <button className={"ghost" + (autoRefresh ? " primary" : "")} onClick={() => setAutoRefresh((v) => !v)} title={autoRefresh ? "Auto-refresh ON" : "Auto-refresh OFF"}>
                {autoRefresh ? "Auto-refresh: ON" : "Auto-refresh: OFF"}
              </button>
              <span className="tag">{filteredRows.length} rows</span>
            </div>
          </div>
          {moduleId === 'target' && activeSubtab === 'targets' && showNewTarget && (
            <div className="panel-b">
              <div className="kv" style={{ gridTemplateColumns: '110px 1fr' }}>
                <div>Value</div>
                <input value={targetValue} onChange={(e) => setTargetValue(e.target.value)} placeholder="example.com or 127.0.0.1" />
                <div>Type</div>
                <select value={targetType} onChange={(e) => setTargetType(e.target.value)}>
                  <option value="domain">Domain</option>
                  <option value="subdomain">Subdomain</option>
                  <option value="ip">IP</option>
                  <option value="cidr">CIDR</option>
                </select>
                <div>Criticality</div>
                <select value={targetCriticality} onChange={(e) => setTargetCriticality(e.target.value)}>
                  <option value="1">1 — Low</option>
                  <option value="2">2</option>
                  <option value="3">3 — Medium</option>
                  <option value="4">4</option>
                  <option value="5">5 — Critical</option>
                </select>
                <div>Owner</div>
                <input value={targetOwner} onChange={(e) => setTargetOwner(e.target.value)} placeholder="Optional owner" />
                <div></div>
                <button className="primary" disabled={actionBusy} onClick={handleCreateTarget}>Register Target</button>
              </div>
            </div>
          )}
          {moduleId === 'target' && activeSubtab === 'programs' && showNewProject && (
            <div className="panel-b">
              <div className="kv" style={{ gridTemplateColumns: '110px 1fr' }}>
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
                <button className="primary" disabled={actionBusy} onClick={handleCreateProgram}>Create Project</button>
              </div>
            </div>
          )}
          <div className="panel-b">
            {module?.has_graph && graphData && (graphData.nodes?.length || graphData.edges?.length) ? (
              <div style={{ marginBottom: 12, padding: 8, border: '1px solid var(--line, #ccc)', borderRadius: 4 }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>Graph: {graphData.nodes?.length ?? 0} nodes, {graphData.edges?.length ?? 0} edges</div>
                <svg width="100%" height="300" viewBox="0 0 600 300" style={{ background: 'var(--panel, #f9f9f9)', borderRadius: 4 }}>
                  {(() => {
                    const nodes = Array.isArray(graphData.nodes) ? graphData.nodes : []
                    const edges = Array.isArray(graphData.edges) ? graphData.edges : []
                    const n = nodes.length
                    if (n === 0) return null
                    const cx = 300, cy = 150, r = 120
                    const pos: Record<string, { x: number; y: number }> = {}
                    nodes.forEach((node: any, i: number) => {
                      const angle = (2 * Math.PI * i) / n
                      const id = String(node.id || node.value || node.label || i)
                      pos[id] = { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) }
                    })
                    return (
                      <>
                        {edges.map((e: any, i: number) => {
                          const src = String(e.source || e.src_id || e.src || '')
                          const tgt = String(e.target || e.dst_id || e.dst || e.target_id || '')
                          const p1 = pos[src], p2 = pos[tgt]
                          if (!p1 || !p2) return null
                          return <line key={`e-${i}`} x1={p1.x} y1={p1.y} x2={p2.x} y2={p2.y} stroke="#999" strokeWidth="1" />
                        })}
                        {nodes.map((node: any, i: number) => {
                          const id = String(node.id || node.value || node.label || i)
                          const p = pos[id]
                          if (!p) return null
                          return (
                            <g key={`n-${i}`}>
                              <circle cx={p.x} cy={p.y} r="6" fill="var(--accent, #0066cc)" />
                              <text x={p.x} y={p.y - 10} textAnchor="middle" fontSize="9" fill="var(--text, #333)">
                                {String(node.label || node.value || node.id || i).slice(0, 12)}
                              </text>
                            </g>
                          )
                        })}
                      </>
                    )
                  })()}
                </svg>
              </div>
            ) : null}
            <DataTable
              columns={tableColumns}
              data={visibleRows}
              loading={loading}
              resetKey={tableResetKey}
              emptyText={needle ? 'No rows match the filter' : undefined}
              onRowClick={(row) => {
                setSelected(row)
                const label = String(row.title || row.name || row.id || row.value || 'Item')
                const path = window.location.pathname
                addRecentItem({ id: String(row.id ?? row.rowId ?? label), label, type: 'asset', path })
                window.dispatchEvent(new CustomEvent('recent-items-changed'))
              }}
              batchActions={hasFindingIds ? [
                {
                  label: 'Mark False Positive',
                  variant: 'default',
                  onClick: async (rows) => {
                    setActionBusy(true)
                    try {
                      // Save undo state before action
                      setUndoStack((prev) => [...prev, { action: 'false_positive', rows: [...rows], prevStatus: 'open' }])
                      const results1 = await Promise.allSettled(rows.map((r) => {
                        const id = r.id
                        if (id == null) return Promise.resolve()
                        return platformCall('POST', `/platform/findings/database/${id}/transition`, { body: { target: 'false_positive', note: 'Batch marked false positive' } })
                      }))
                      const ok1 = results1.filter((r) => r.status === 'fulfilled').length
                      const fail1 = results1.length - ok1
                      if (fail1 > 0) {
                        notify('warning', 'Findings', `Marked ${ok1} of ${rows.length} finding(s) as false positive (${fail1} failed)`)
                      } else {
                        notify('success', 'Findings', `Marked ${ok1} finding(s) as false positive`)
                      }
                      window.dispatchEvent(new CustomEvent('refresh-data'))
                    } catch (e) {
                      notify('error', 'Findings', errorText(e, 'Failed to mark false positive'))
                    } finally {
                      setActionBusy(false)
                    }
                  },
                },
                {
                  label: 'Delete',
                  variant: 'danger',
                  onClick: async (rows) => {
                    setActionBusy(true)
                    try {
                      // Save undo state before action
                      setUndoStack((prev) => [...prev, { action: 'delete', rows: [...rows], prevStatus: 'open' }])
                      const results2 = await Promise.allSettled(rows.map((r) => {
                        const id = r.id
                        if (id == null) return Promise.resolve()
                        return platformCall('POST', `/platform/findings/database/${id}/transition`, { body: { target: 'suppressed', note: 'Batch deleted' } })
                      }))
                      const ok2 = results2.filter((r) => r.status === 'fulfilled').length
                      const fail2 = results2.length - ok2
                      if (fail2 > 0) {
                        notify('warning', 'Findings', `Deleted ${ok2} of ${rows.length} finding(s) (${fail2} failed)`)
                      } else {
                        notify('success', 'Findings', `Deleted ${ok2} finding(s)`)
                      }
                      window.dispatchEvent(new CustomEvent('refresh-data'))
                    } catch (e) {
                      notify('error', 'Findings', errorText(e, 'Failed to delete findings'))
                    } finally {
                      setActionBusy(false)
                    }
                  },
                },
              ] : undefined}
            />
            <div className="rowfoot">
              <span>
                {filteredRows.length ? `Showing ${visibleRows.length} of ${filteredRows.length}` : (needle ? 'No rows match the filter' : (emptyText || 'No rows'))}
              </span>
            </div>
            <div ref={sentinelRef} style={{ height: 1, margin: "8px 0" }} />
            {visibleCount < filteredRows.length && (
              <div style={{ textAlign: "center", padding: "8px", color: "var(--muted)", fontSize: "12px" }}>
                Loading more rows... ({visibleCount} of {filteredRows.length})
              </div>
            )}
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
        <Panel title="Evidence" subtitle={selected ? 'Linked records' : 'Select a row'}>
          <div className="kv" style={{ fontSize: '11px' }}>
            {selected ? <><div>Evidence</div><div>{String(selected.evidence ?? selected.description ?? selected.raw ?? 'No evidence field on this record')}</div></> : <><div>No evidence</div><div>Select a row to view its evidence</div></>}
            {evidence.length > 0 && <><div>Collected</div><div>{evidence.length} evidence records for this module</div></>}
          </div>
        </Panel>
      </div>
      {ACTION_MODULES.has(moduleId) && (
        <ModuleActions moduleId={moduleId} selected={selected} programId={activeProgramId} />
      )}
      <div className="section-title">History</div>
      <DataTable
        columns={[
          { key: 'asset_value', label: 'Asset' },
          { key: 'event', label: 'Event' },
          { key: 'source', label: 'Source' },
          { key: 'created_at', label: 'Time' }
        ]}
        data={history}
        loading={false}
      />
    </div>
  )
}
function RowDetail({ label, value }: { label: string; value: unknown }) {
  const text = value === null || value === undefined ? '(empty)' : typeof value === 'object' ? JSON.stringify(value) : String(value)
  return <><div>{label}</div><div>{text}</div></>
}

// §22.6 module action buttons: run through the platform bridge so GUI and
// CLI execute the same engines against the same database.
const ACTION_MODULES = new Set(['findings', 'assets', 'parameters', 'javascript', 'email', 'api', 'target', 'reports', 'security'])

function ModuleActions({ moduleId, selected, programId }: { moduleId: string; selected: RowData | null; programId: number | null }) {
  const { platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<unknown>(null)
  const [text, setText] = useState('')
  const [numId, setNumId] = useState('')
  const [targetState, setTargetState] = useState('confirmed')
  const selectedId = selected?.id != null ? String(selected.id) : ''

  const run = async (label: string, fn: () => Promise<unknown>) => {
    setBusy(true)
    try {
      const r = (await fn()) as { status?: string; error?: string } | null
      setResult(r)
      if (r?.status === 'error') notify('error', label, r.error || 'Failed')
      else notify('success', label, 'Done')
    } catch (e) {
      notify('error', label, errorText(e, 'Failed'))
    } finally { setBusy(false) }
  }

  const pid = programId ?? undefined
  const rowId = numId.trim() || selectedId

  return (
    <Panel title="Actions" subtitle="Same engines as the CLI, via the platform API">
      <div className="formgrid">
        {moduleId === 'findings' && (
          <>
            <label>Finding ID<input value={numId} onChange={(e) => setNumId(e.target.value)} placeholder={selectedId || '12'} /></label>
            <label>Transition to<input value={targetState} onChange={(e) => setTargetState(e.target.value)} placeholder="confirmed | false_positive | duplicate" /></label>
            <label>Candidate ID (promote)<input value={text} onChange={(e) => setText(e.target.value)} placeholder="candidate id" /></label>
          </>
        )}
        {moduleId === 'assets' && (
          <label>Root domain<input value={text} onChange={(e) => setText(e.target.value)} placeholder={String(selected?.value ?? selected?.asset ?? 'example.com')} /></label>
        )}
        {moduleId === 'email' && (
          <label>Target domain<input value={text} onChange={(e) => setText(e.target.value)} placeholder={String(selected?.domain ?? 'example.com')} /></label>
        )}
        {(moduleId === 'javascript') && (
          <label>Crawl job ID<input value={numId} onChange={(e) => setNumId(e.target.value)} placeholder="1" /></label>
        )}
        {moduleId === 'target' && (
          <label>Program note<textarea value={text} onChange={(e) => setText(e.target.value)} rows={2} /></label>
        )}
      </div>
      <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {moduleId === 'findings' && (
          <>
            <button className="primary" disabled={busy || !rowId} onClick={() => run('Transition Finding', () => platformCall('POST', `/findings/${rowId}/transition`, { body: { target: targetState } }))}>Transition</button>
            <button className="ghost" disabled={busy || !text.trim()} onClick={() => run('Promote Candidate', () => platformCall('POST', '/findings/promote', { body: { program_id: pid, candidate_id: Number(text) } }))}>Promote Candidate</button>
          </>
        )}
        {moduleId === 'assets' && (
          <button className="primary" disabled={busy || !text.trim()} onClick={() => run('Enrich Asset', () => platformCall('POST', '/assets/enrich', { body: { program_id: pid, root: text.trim() } }))}>Enrich Asset</button>
        )}
        {moduleId === 'parameters' && (
          <button className="primary" disabled={busy} onClick={() => run('Collect Parameters', () => platformCall('POST', '/parameters/collect', { body: { program_id: pid } }))}>Collect Parameters</button>
        )}
        {moduleId === 'javascript' && (
          <>
            <button className="primary" disabled={busy || !numId.trim()} onClick={() => run('Collect JS', () => platformCall('POST', '/js/collect', { body: { program_id: pid, job_id: Number(numId) } }))}>Collect from Job</button>
            <button className="ghost" disabled={busy} onClick={() => run('Analyze JS', () => platformCall('POST', '/js/analyze', { body: { program_id: pid, job_id: numId.trim() ? Number(numId) : undefined } }))}>Analyze</button>
          </>
        )}
        {moduleId === 'email' && (
          <button className="primary" disabled={busy || !text.trim()} onClick={() => run('Email Scan', () => platformCall('POST', '/email/scan', { body: { program_id: pid, target: text.trim() } }))}>Scan Domain</button>
        )}
        {moduleId === 'api' && (
          <button className="primary" disabled={busy} onClick={() => run('Rebuild Access Map', () => platformCall('POST', '/access/map', { body: { program_id: pid } }))}>Rebuild Permission Map</button>
        )}
        {moduleId === 'target' && (
          <>
            <button className="primary" disabled={busy || !text.trim() || pid == null} onClick={() => run('Add Program Note', () => platformCall('POST', `/programs/${pid}/notes`, { body: { body: text.trim(), tags: [] } }))}>Add Note</button>
            <button className="ghost" disabled={busy || pid == null} onClick={() => run('Program Notes', () => platformCall('GET', `/programs/${pid}/notes`))}>Load Notes</button>
          </>
        )}
        {moduleId === 'reports' && (
          <button className="primary" disabled={busy} onClick={() => run('Bugcrowd Reports', () => platformCall('GET', '/reports/bugcrowd', { query: { program_id: pid } }))}>Load Bugcrowd Reports</button>
        )}
        {moduleId === 'security' && (
          <button className="primary" disabled={busy} onClick={() => run('Recent Scans', () => platformCall('GET', '/scans', { query: { program_id: pid, limit: 50 } }))}>Load Recent Scans</button>
        )}
      </div>
      {result != null && (
        <pre style={{ marginTop: 10, whiteSpace: 'pre-wrap', maxHeight: 320, overflow: 'auto' }}>
          {JSON.stringify((result as { result?: unknown } | null)?.result ?? result, null, 2)?.slice(0, 6000)}
        </pre>
      )}
    </Panel>
  )
}