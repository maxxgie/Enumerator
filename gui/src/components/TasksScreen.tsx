import { Fragment, useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

interface QueueStats {
  queued?: number
  running?: number
  done?: number
  failed?: number
  total?: number
  [k: string]: unknown
}

type RowData = Record<string, unknown>

export function TasksScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQueue, queueControl, platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [stats, setStats] = useState<QueueStats>({})
  const [jobs, setJobs] = useState<RowData[]>([])
  const [workers, setWorkers] = useState<RowData[]>([])
  const [paused, setPaused] = useState(false)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [scheduler, setScheduler] = useState<Record<string, unknown> | null>(null)
  const [schedStats, setSchedStats] = useState<Record<string, unknown>>({})

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [r, schedRes] = await Promise.all([
        getQueue(),
        platformCall('GET', '/platform/task-scheduler/status').catch(() => null),
      ])
      setStats(r?.stats || {})
      setJobs(Array.isArray(r?.jobs) ? r.jobs : [])
      setWorkers(Array.isArray(r?.workers) ? r.workers : [])
      setPaused(!!r?.paused)
      const schedBody = (schedRes?.result ?? schedRes ?? {}) as Record<string, unknown>
      setScheduler(schedBody)
      setSchedStats(schedBody?.stats && typeof schedBody.stats === 'object'
        ? (schedBody.stats as Record<string, unknown>) : {})
    } catch {
      setJobs([]); setWorkers([])
      setScheduler(null); setSchedStats({})
    } finally {
      setLoading(false)
    }
  }, [getQueue, platformCall])

  useEffect(() => {
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [load, refreshKey])

  const control = async (action: 'pause' | 'resume' | 'cancel') => {
    setBusy(true)
    try {
      await queueControl(action)
      notify('info', 'Queue', action === 'pause' ? 'Queue paused' : action === 'resume' ? 'Queue resumed' : 'Cancelled queued jobs')
      await load()
    } catch (e) {
      notify('error', 'Queue', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Tasks"
        description="Background queue jobs and worker pool."
        meta={<>
          <div>Status: {paused ? 'Paused' : 'Running'}</div>
          <div>Jobs: {jobs.length}</div>
          <div>Workers: {workers.length}</div>
        </>}
      />

      <Panel title="Queue Controls">
        <div className="rowfoot" style={{ gap: 10 }}>
          <button className="primary" onClick={() => control(paused ? 'resume' : 'pause')} disabled={busy}>
            {paused ? 'Resume' : 'Pause'}
          </button>
          <button className="ghost" onClick={() => control('cancel')} disabled={busy}>Cancel Queued</button>
          <span className="tag">
            queued={stats.queued ?? 0} running={stats.running ?? 0} done={stats.done ?? 0} failed={stats.failed ?? 0}
          </span>
        </div>
      </Panel>

      <Panel title="Platform Task Scheduler" subtitle="The scheduler that runs queue tasks, workflows and findings processing">
        {scheduler ? (
          <>
            <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
              <span className="tag">state={String(schedStats.scheduler_state ?? 'unknown')}</span>
              <span className="tag">running_tasks={String(schedStats.running_tasks ?? 0)}</span>
              <span className="tag">submitted={String(schedStats.tasks_submitted ?? schedStats.submitted ?? 0)}</span>
              <span className="tag">completed={String(schedStats.tasks_completed ?? schedStats.completed ?? 0)}</span>
              <span className="tag">failed={String(schedStats.tasks_failed ?? schedStats.failed ?? 0)}</span>
            </div>
            <div className="kv" style={{ fontSize: '11px', gridTemplateColumns: '220px 1fr' }}>
              {Object.entries(schedStats).map(([k, v]) => {
                const text = typeof v === 'object' && v !== null
                  ? JSON.stringify(v)
                  : String(v ?? '—')
                return (
                  <Fragment key={k}>
                    <div>{k}</div>
                    <div style={{ wordBreak: 'break-word' }}>{text.length > 400 ? `${text.slice(0, 400)}…` : text}</div>
                  </Fragment>
                )
              })}
            </div>
          </>
        ) : (
          <div>Task scheduler is not available.</div>
        )}
      </Panel>

      <div className="section-title">Jobs</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'root', label: 'Target' },
          { key: 'status', label: 'Status' },
          { key: 'worker', label: 'Worker' },
          { key: 'updated_at', label: 'Updated' }
        ]}
        data={jobs}
        loading={loading}
      />

      <div className="section-title">Workers</div>
      <DataTable
        columns={[
          { key: 'worker_id', label: 'Worker' },
          { key: 'hostname', label: 'Host' },
          { key: 'status', label: 'Status' },
          { key: 'load', label: 'Load' },
          { key: 'capacity', label: 'Capacity' },
          { key: 'alive', label: 'Alive' }
        ]}
        data={workers}
        loading={loading}
      />
    </div>
  )
}