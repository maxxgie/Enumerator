import { useCallback, useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'

interface JobRow { id?: number; status?: string; root?: string; worker?: string }

export function LiveTaskStrip() {
  const { getActivity } = useApi()
  const [jobs, setJobs] = useState<JobRow[]>([])
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem('live-task-strip-collapsed') === '1' } catch { return false }
  })

  const load = useCallback(async () => {
    try {
      const r = await getActivity()
      if (r?.status === 'ok') {
        setJobs(Array.isArray(r.jobs) ? r.jobs : [])
      }
    } catch { /* keep previous */ }
  }, [getActivity])

  useEffect(() => {
    load()
    const t = setInterval(load, 4000)
    return () => clearInterval(t)
  }, [load])

  useEffect(() => {
    try { localStorage.setItem('live-task-strip-collapsed', collapsed ? '1' : '0') } catch { /* ignore */ }
  }, [collapsed])

  const running = jobs.filter((j) => j.status === 'running' || j.status === 'queued')
  const failed = jobs.filter((j) => j.status === 'failed' || j.status === 'dead')

  if (collapsed) {
    return (
      <div className="live-task-strip collapsed" role="region" aria-label="Live tasks (collapsed)">
        <button className="btn-icon" onClick={() => setCollapsed(false)} title="Show live tasks" aria-label="Show live tasks">▲</button>
        <span className="live-task-strip-label">Live tasks</span>
        {running.length > 0 && <span className="live-task-chip running">{running.length} running</span>}
        {failed.length > 0 && <span className="live-task-chip failed">{failed.length} failed</span>}
      </div>
    )
  }

  return (
    <div className="live-task-strip" role="region" aria-label="Live background tasks">
      <span className="live-task-strip-label">Live tasks</span>
      <span className="live-task-chip running">{running.length} running</span>
      <span className="live-task-chip queued">{jobs.filter((j) => j.status === 'queued').length} queued</span>
      {failed.length > 0 && <span className="live-task-chip failed">{failed.length} failed</span>}
      <div className="live-task-list">
        {running.slice(0, 5).map((j) => (
          <span key={j.id} className="live-task-item" title={j.root || ''}>
            #{j.id} {j.root || 'task'}{j.worker ? ` (${j.worker})` : ''}
          </span>
        ))}
        {running.length === 0 && <span className="live-task-empty">No background tasks.</span>}
      </div>
      <button className="btn-icon" onClick={() => setCollapsed(true)} title="Collapse live tasks" aria-label="Collapse live tasks">▼</button>
    </div>
  )
}
