import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function ScheduleScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { listSchedule, createSchedule, runSchedule, platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [rows, setRows] = useState<RowData[]>([])
  const [runs, setRuns] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [cron, setCron] = useState('')
  const [taskName, setTaskName] = useState('recon')
  const [nextRun, setNextRun] = useState('')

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

  const loadRuns = useCallback(async () => {
    try {
      const r = await platformCall('GET', '/schedule/runs', { query: { limit: 100 } })
      const list = r?.result?.runs ?? r?.runs ?? []
      setRuns(Array.isArray(list) ? list : [])
    } catch { setRuns([]) }
  }, [platformCall])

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

  return (
    <div>
      <PageHeader
        title="Schedule"
        description="Cron-based task definitions. Create schedules and run due jobs on demand."
        meta={<div>Schedules: {rows.length}</div>}
      />

      <Panel title="New Schedule">
        <div className="formgrid">
          <label>Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="nightly-recon" />
          </label>
          <label>Cron (optional)
            <input value={cron} onChange={(e) => setCron(e.target.value)} placeholder="0 2 * * *" />
          </label>
          <label>Task
            <input value={taskName} onChange={(e) => setTaskName(e.target.value)} placeholder="recon" />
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

      <div className="section-title">Schedules</div>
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