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

type RowData = Record<string, unknown>

export function WorkersScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQueue } = useApi()
  const [workers, setWorkers] = useState<RowData[]>([])
  const [stats, setStats] = useState<QueueStats>({})
  const [paused, setPaused] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getQueue()
      setWorkers(Array.isArray(r?.workers) ? r.workers : [])
      setStats(r?.stats || {})
      setPaused(!!r?.paused)
    } catch { setWorkers([]) } finally { setLoading(false) }
  }, [getQueue])

  useEffect(() => {
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [load, refreshKey])

  const alive = workers.filter((w) => w.alive).length

  return (
    <div>
      <PageHeader title="Workers" description="Worker pool nodes and capacity."
        meta={<><div>Workers: {workers.length}</div><div>Alive: {alive}</div><div>Queue: {paused ? 'Paused' : 'Running'}</div></>} />

      <Panel title="Queue">
        <div className="rowfoot">
          <span className="tag">
            total={stats.total ?? 0} queued={stats.queued ?? 0} running={stats.running ?? 0} done={stats.done ?? 0} failed={stats.failed ?? 0}
          </span>
        </div>
      </Panel>

      <div className="section-title">Worker Nodes</div>
      <DataTable
        columns={[
          { key: 'worker_id', label: 'Worker' },
          { key: 'hostname', label: 'Host' },
          { key: 'status', label: 'Status' },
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