import { useCallback, useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function ScheduleScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const {
    listSchedule,
    createSchedule,
    runSchedule,
    listWorkflows,
    createAutomationSchedule,
  } = useApi()
  const { notify } = useNotifyStore()

  const [rows, setRows] = useState<RowData[]>([])
  const [autoSchedules, setAutoSchedules] = useState<RowData[]>([])
  const [automationWorkflows, setAutomationWorkflows] = useState<RowData[]>([])
  const [runs, setRuns] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [cron, setCron] = useState('')
  const [taskName, setTaskName] = useState('recon')
  const [nextRun, setNextRun] = useState('')

  /* Automation workflow schedule form */
  const [selWorkflowId, setSelWorkflowId] = useState<number | null>(null)
  const [autoCron, setAutoCron] = useState('every 1 h')
  const [autoBusy, setAutoBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await listSchedule()
      setRows(Array.isArray(r) ? r : [])
    } catch {
      setRows([])
    } finally {
      setLoading(false)
    }
  }, [listSchedule])

  useEffect(() => { load() }, [load, refreshKey])

  const loadAutoSchedules = useCallback(async () => {
    const [wfs, auto] = await Promise.all([
      listWorkflows().catch(() => [] as RowData[]),
      window.fetch(`/api/gui/automation/schedules`).then((res) => res.json()).catch(() => ({} as RowData)),
    ])
    setAutomationWorkflows(Array.isArray(wfs) ? wfs : [])
    setAutoSchedules(Array.isArray(auto?.schedules) ? auto.schedules : [])
    if (wfs.length && selWorkflowId == null) {
      setSelWorkflowId(Number(wfs[0].id))
    }
  }, [listWorkflows, selWorkflowId])

  useEffect(() => { loadAutoSchedules() }, [loadAutoSchedules, refreshKey])

  const loadRuns = useCallback(async () => {
    try {
      const r = await window.fetch(`/api/schedule/runs?limit=100`).then((res) => res.json()).catch(() => ({} as RowData))
      const list = r?.result?.runs ?? r?.runs ?? []
      setRuns(Array.isArray(list) ? list : [])
    } catch { setRuns([]) }
  }, [])

  useEffect(() => { loadRuns() }, [loadRuns, refreshKey])

  const create = async () => {
    if (!name.trim()) { notify('error', 'Schedule', 'Name required'); return }
    setBusy(true)
    try {
      const r = await createSchedule({
        name: name.trim(),
        cron: cron.trim(),
        task_name: taskName.trim() || 'recon',
        next_run: nextRun.trim() || null
      })
      if (r?.status === 'ok') {
        notify('success', 'Schedule', `Created schedule "${r.name}"`)
        setName(''); setCron(''); setNextRun('')
        await load()
      } else {
        notify('error', 'Schedule', r?.error || 'Failed to create schedule')
      }
    } catch (e) {
      notify('error', 'Schedule', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const runDue = async () => {
    setBusy(true)
    try {
      const r = await runSchedule()
      if (r?.status === 'ok') {
        const n = Array.isArray(r.runs) ? r.runs.length : 0
        notify('success', 'Schedule', `Ran ${n} due schedule(s)`)
        await load()
      } else {
        notify('error', 'Schedule', r?.error || 'Failed to run due schedules')
      }
    } catch (e) {
      notify('error', 'Schedule', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const scheduleAutomation = async () => {
    if (selWorkflowId == null) { notify('error', 'Schedule', 'Select a workflow'); return }
    setAutoBusy(true)
    try {
      const r = await createAutomationSchedule({
        workflow_id: selWorkflowId,
        cron: autoCron.trim(),
        enabled: true,
      })
      const body = (r ?? {}) as RowData
      if (body.status === 'ok') {
        notify('success', 'Schedule', `Scheduled workflow #${selWorkflowId}`)
        setAutoCron('every 1 h')
        await loadAutoSchedules()
      } else {
        notify('error', 'Schedule', String(body.error || 'Failed to schedule workflow'))
      }
    } catch (e) {
      notify('error', 'Schedule', (e as Error)?.message || 'Failed')
    } finally { setAutoBusy(false) }
  }

  const runWorkflow = async (id: number) => {
    setBusy(true)
    try {
      const r = await window.fetch(`/api/gui/automation/workflows/${id}/run`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ resume: true })
      }).then((res) => res.json()).catch(() => ({} as RowData))
      if (r?.status === 'ok') {
        notify('success', 'Workflow', `Workflow #${id} started`)
      } else {
        notify('error', 'Workflow', r?.error || 'Failed to run workflow')
      }
    } catch (e) {
      notify('error', 'Workflow', (e as Error)?.message || 'Failed')
    } finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader
        title="Schedule"
        description="Cron-based task definitions and automation workflow schedules."
        meta={<div>Schedules: {rows.length} &nbsp;|&nbsp; Workflow schedules: {autoSchedules.length}</div>}
      />

      {/* --- Generic task schedule form --- */}
      <Panel title="New Task Schedule">
        <div className="formgrid">
          <label>Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="nightly-recon" />
          </label>
          <label>Cron (optional)
            <input value={cron} onChange={(e) => setCron(e.target.value)} placeholder="0 2 * * *" />
          </label>
          <label>Task
            <select value={taskName} onChange={(e) => setTaskName(e.target.value)}>
              <option value="recon">Recon</option>
              <option value="crawl">Crawl</option>
              <option value="http">HTTP Probe</option>
              <option value="vuln">Vulnerability</option>
              <option value="validate">Validate</option>
              <option value="report">Report</option>
            </select>
          </label>
          <label>Next Run (ISO-8601, optional)
            <input value={nextRun} onChange={(e) => setNextRun(e.target.value)} placeholder="2027-01-01T02:00:00Z" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8 }}>
          <button className="primary" onClick={create} disabled={busy}>Create Schedule</button>
          <button className="ghost" onClick={runDue} disabled={busy}>Run Due Now</button>
        </div>
      </Panel>

      {/* --- Automation workflow schedule form --- */}
      <Panel title="Schedule Automation Workflow" subtitle="Pick an existing workflow and set a cron to run it automatically">
        <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 200 }}>
            Workflow
            <select
              value={selWorkflowId != null ? String(selWorkflowId) : ''}
              onChange={(e) => setSelWorkflowId(e.target.value ? Number(e.target.value) : null)}
            >
              <option value="">Select workflow</option>
              {automationWorkflows.map((w) => (
                <option key={String(w.id)} value={String(w.id)}>{String(w.name) || `Workflow #${w.id}`}</option>
              ))}
            </select>
          </label>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 200 }}>
            Cron
            <input value={autoCron} onChange={(e) => setAutoCron(e.target.value)} placeholder="every 1 h" />
          </label>
          <button className="primary" onClick={scheduleAutomation} disabled={autoBusy || selWorkflowId == null}>
            {autoBusy ? 'Scheduling…' : 'Schedule Workflow'}
          </button>
          <button className="ghost" onClick={() => window.fetch(`/api/gui/automation/workflows/suggest?program_id=1`, { method: 'GET' }).then((res) => res.json()).catch(() => ({} as RowData)).then((body) => {
            if (body.status === 'ok' && body.definition) {
              // Just notify; creation happens in Workflow Builder screen
              notify('info', 'Workflow', 'Use Workflow Builder to create from suggestion')
            }
          })}>Suggest from Recon</button>
        </div>
      </Panel>

      {/* --- Generic schedules table --- */}
      <div className="section-title">Task Schedules</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'name', label: 'Name' },
          { key: 'cron', label: 'Cron' },
          { key: 'task_name', label: 'Task' },
          { key: 'next_run', label: 'Next Run' },
          { key: 'enabled', label: 'Enabled' }
        ]}
        data={rows}
        loading={loading}
      />

      {/* --- Automation workflow schedules table --- */}
      <div className="section-title">Workflow Schedules</div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
        {automationWorkflows.map((wf) => {
          const wid = Number((wf as any).id)
          return (
            <button
              key={wid}
              className="ghost"
              onClick={() => runWorkflow(wid)}
              disabled={busy}
            >
              Run #{wid}
            </button>
          )
        })}
        {automationWorkflows.length === 0 && <span style={{ color: 'var(--muted)' }}>No workflows yet.</span>}
      </div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'workflow_id', label: 'Workflow' },
          { key: 'cron', label: 'Cron' },
          { key: 'enabled', label: 'Enabled' },
          { key: 'next_run', label: 'Next Run' },
        ]}
        data={autoSchedules}
        loading={loading}
        emptyText="No workflow schedules yet. Create one above."
      />

      {/* --- Recent runs --- */}
      <div className="section-title">Recent Runs</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'workflow_id', label: 'Workflow' },
          { key: 'status', label: 'Status' },
          { key: 'started_at', label: 'Started' },
          { key: 'finished_at', label: 'Finished' },
          { key: 'error', label: 'Error' }
        ]}
        data={runs}
        loading={false}
      />
      <div className="rowfoot" style={{ marginTop: 8 }}>
        <button className="ghost" onClick={loadRuns}>Reload Runs</button>
      </div>
    </div>
  )
}
