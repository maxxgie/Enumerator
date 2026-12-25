import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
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

interface QueuePayload {
  workers?: RowData[]
  paused?: boolean
  queued_total?: number
  task_stats?: QueueStats
  job_stats?: QueueStats
  stats?: QueueStats
  [k: string]: unknown
}

type RowData = Record<string, unknown>

export function WorkersScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQueue } = useApi()
  const [workers, setWorkers] = useState<RowData[]>([])
  const [taskStats, setTaskStats] = useState<QueueStats>({})
  const [jobStats, setJobStats] = useState<QueueStats>({})
  const [queuedTotal, setQueuedTotal] = useState(0)
  const [paused, setPaused] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = (await getQueue()) as QueuePayload
      setWorkers(Array.isArray(r?.workers) ? r.workers : [])
      setTaskStats(r?.task_stats || {})
      setJobStats(r?.job_stats || r?.stats || {})
      setQueuedTotal(Number(r?.queued_total ?? 0))
      setPaused(!!r?.paused)
    } catch { setWorkers([]) } finally { setLoading(false) }
  }, [getQueue])

  useEffect(() => {
    load()
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [load, refreshKey])

  const alive = workers.filter((w) => w.alive).length
  const busy = workers.filter((w) => w.status === 'running' || w.status === 'assigned').length
  const idle = workers.filter((w) => w.status === 'idle').length

  return (
    <div>
      <PageHeader title="Workers" description="Worker pool nodes and capacity."
        meta={<><div>Workers: {workers.length}</div><div>Alive: {alive}</div><div>Busy: {busy}</div><div>Idle: {idle}</div><div>Queue: {paused ? 'Paused' : 'Running'}</div></>} />

      <Panel title="Queue">
        <div className="rowfoot" style={{ gap: 16, flexWrap: 'wrap' }}>
          <span className="tag">
            Queued total: {queuedTotal}
          </span>
          <span className="tag">
            Tasks: queued={taskStats.queued ?? 0} running={taskStats.running ?? 0} done={taskStats.done ?? 0} failed={taskStats.failed ?? 0}
          </span>
          <span className="tag">
            Jobs: total={jobStats.total ?? 0} queued={jobStats.queued ?? 0} running={jobStats.running ?? 0} done={jobStats.done ?? 0} failed={jobStats.failed ?? 0}
          </span>
        </div>
      </Panel>

      <div className="section-title">Worker Nodes</div>
      <DataTable
        columns={[
          { key: 'worker_id', label: 'Worker' },
          { key: 'worker_type', label: 'Type' },
          { key: 'hostname', label: 'Host' },
          { key: 'status', label: 'Status' },
          { key: 'current_task', label: 'Current Task' },
          { key: 'current_engine', label: 'Engine' },
          { key: 'tasks_completed', label: 'Done' },
          { key: 'tasks_failed', label: 'Failed' },
          { key: 'load', label: 'Load' },
          { key: 'capacity', label: 'Capacity' },
          { key: 'alive', label: 'Alive' },
          { key: 'last_heartbeat', label: 'Last Heartbeat' }
        ]}
        data={workers}
        loading={loading}
      />
    </div>
  )
}
