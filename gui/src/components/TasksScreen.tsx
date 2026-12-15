import { useState, useEffect, useCallback } from 'react'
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
  const { getQueue, queueControl } = useApi()
  const { notify } = useNotifyStore()
  const [stats, setStats] = useState<QueueStats>({})
  const [jobs, setJobs] = useState<RowData[]>([])
  const [workers, setWorkers] = useState<RowData[]>([])
  const [paused, setPaused] = useState(false)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getQueue()
      setStats(r?.stats || {})
      setJobs(Array.isArray(r?.jobs) ? r.jobs : [])
      setWorkers(Array.isArray(r?.workers) ? r.workers : [])
      setPaused(!!r?.paused)
    } catch {
      setJobs([]); setWorkers([])
    } finally {
      setLoading(false)
    }
  }, [getQueue])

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