import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

interface EngineStat {
  queued: number
  active: number
  limit: number
}

interface ExecStats {
  global_limit?: number
  metrics?: {
    avg_queue_wait_seconds?: number
    queue_wait_samples?: number
    active_runs?: number
    queue_depth?: number
    duplicates_dropped?: number
  }
  per_engine?: Record<string, EngineStat>
  dedup_drops?: Record<string, number>
  buffer_evictions?: number
  stale_workers?: Array<{ worker_id?: string; last_heartbeat?: string; status?: string }>
  status?: string
  error?: string
}

type RowData = Record<string, unknown>

export function ExecutionDashboardScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getExecutionStats } = useApi()
  const [stats, setStats] = useState<ExecStats>({})
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = (await getExecutionStats()) as ExecStats
      setStats(r || {})
    } catch {
      setStats({})
    } finally {
      setLoading(false)
    }
  }, [getExecutionStats])

  useEffect(() => {
    load()
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [load, refreshKey])

  const perEngine = stats.per_engine || {}
  const engineRows: RowData[] = Object.entries(perEngine).map(([name, v]) => ({
    engine: name,
    queued: v.queued ?? 0,
    active: v.active ?? 0,
    limit: v.limit ?? 0,
  }))

  const dropRows: RowData[] = Object.entries(stats.dedup_drops || {}).map(([run, n]) => ({
    run_id: run,
    dropped: n,
  }))

  const staleRows: RowData[] = (stats.stale_workers || []).map((w) => ({
    worker_id: w.worker_id,
    last_heartbeat: w.last_heartbeat,
    status: w.status,
  }))

  const totalQueued = engineRows.reduce((a, r) => a + Number(r.queued || 0), 0)
  const totalActive = engineRows.reduce((a, r) => a + Number(r.active || 0), 0)

  return (
    <div>
      <PageHeader
        title="Execution Dashboard"
        description="Scheduler, buffer and worker health for the execution bus."
        meta={
          <>
            <div>Global limit: {stats.global_limit ?? 0}</div>
            <div>Queued: {totalQueued}</div>
            <div>Active: {totalActive}</div>
            <div>Buffer evictions: {stats.buffer_evictions ?? 0}</div>
            <div>Stale workers: {staleRows.length}</div>
          </>
        }
      />

      <Panel title="Per-Engine Limits">
        <div className="rowfoot" style={{ gap: 16, flexWrap: 'wrap', marginBottom: 8 }}>
          <span className="tag">Global limit: {stats.global_limit ?? 0}</span>
          <span className="tag">Engines: {engineRows.length}</span>
        </div>
        <DataTable
          columns={[
            { key: 'engine', label: 'Engine' },
            { key: 'queued', label: 'Queued' },
            { key: 'active', label: 'Active' },
            { key: 'limit', label: 'Configured Limit' },
          ]}
          data={engineRows}
          loading={loading}
        />
      </Panel>

      <Panel title="Metrics">
        <div className="rowfoot" style={{ gap: 16, flexWrap: 'wrap' }}>
          <span className="tag">Avg queue wait: {Number(stats.metrics?.avg_queue_wait_seconds ?? 0).toFixed(3)}s</span>
          <span className="tag">Queue wait samples: {stats.metrics?.queue_wait_samples ?? 0}</span>
          <span className="tag">Active runs: {stats.metrics?.active_runs ?? 0}</span>
          <span className="tag">Queue depth: {stats.metrics?.queue_depth ?? 0}</span>
          <span className="tag">Duplicates dropped: {stats.metrics?.duplicates_dropped ?? 0}</span>
        </div>
      </Panel>

      <Panel title="Dedup Drops" subtitle="Duplicate events ignored per run">
        <DataTable
          columns={[
            { key: 'run_id', label: 'Run ID' },
            { key: 'dropped', label: 'Dropped' },
          ]}
          data={dropRows}
          loading={loading}
        />
      </Panel>

      <Panel title="Stale Workers" subtitle="Workers with no recent heartbeat">
        <DataTable
          columns={[
            { key: 'worker_id', label: 'Worker' },
            { key: 'status', label: 'Status' },
            { key: 'last_heartbeat', label: 'Last Heartbeat' },
          ]}
          data={staleRows}
          loading={loading}
        />
      </Panel>
    </div>
  )
}
