import { useState, useMemo, useEffect, useCallback } from 'react'
import { useLogWebSocket } from '../hooks/useWebSocket'
import { useApi } from '../hooks/useApi'

const LOG_TABS = [
  { id: 'events', label: 'Event log' },
  { id: 'tasks', label: 'Tasks' },
  { id: 'http', label: 'HTTP history' },
  { id: 'errors', label: 'Errors' },
  { id: 'audit', label: 'Audit' }
]

interface LogLine {
  ts: string
  src: string
  msg: string
  level?: string
  status?: string
}

type RowData = Record<string, unknown>

function tsOf(value?: string): string {
  if (!value) return new Date().toLocaleTimeString()
  const d = new Date(value)
  if (isNaN(d.getTime())) return value.slice(11, 19) || value
  return d.toLocaleTimeString()
}

export function LogDock() {
  const [activeTab, setActiveTab] = useState('events')
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem('logdock-collapsed') === '1' } catch { return false }
  })
  const { connected, logs, clearLogs } = useLogWebSocket()
  const { getActivity } = useApi()
  const [events, setEvents] = useState<RowData[]>([])
  const [jobs, setJobs] = useState<RowData[]>([])
  const [schedules, setSchedules] = useState<RowData[]>([])

  useEffect(() => {
    try { localStorage.setItem('logdock-collapsed', collapsed ? '1' : '0') } catch { /* ignore */ }
  }, [collapsed])

  useEffect(() => {
    const handler = () => clearLogs()
    window.addEventListener('clear-logs', handler)
    return () => window.removeEventListener('clear-logs', handler)
  }, [clearLogs])

  const load = useCallback(async () => {
    try {
      const r = await getActivity()
      if (r?.status === 'ok') {
        setEvents(Array.isArray(r.events) ? r.events : [])
        setJobs(Array.isArray(r.jobs) ? r.jobs : [])
        setSchedules(Array.isArray(r.schedules) ? r.schedules : [])
      }
    } catch { /* keep previous */ }
  }, [getActivity])

  useEffect(() => {
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [load])

  const lines = useMemo<LogLine[]>(() => {
    const out: LogLine[] = []
    for (const e of events) {
      out.push({ ts: tsOf(String(e.ts ?? '')), src: 'audit', msg: `${e.event || 'event'}${e.actor ? ' by ' + String(e.actor) : ''}${e.root ? ' ' + String(e.root) : ''}${e.job_id != null ? ' job#' + String(e.job_id) : ''}` })
    }
    for (const j of jobs) {
      out.push({ ts: tsOf(String(j.updated_at ?? j.created_at ?? '')), src: 'job', msg: `#${String(j.id)} ${String(j.root ?? '')} — ${String(j.status)}${j.worker ? ' (' + String(j.worker) + ')' : ''}`, level: j.status === 'failed' ? 'error' : undefined, status: String(j.status ?? '') })
    }
    for (const s of schedules) {
      out.push({ ts: tsOf(String(s.next_run ?? '')), src: 'sched', msg: `${String(s.name ?? '')} [${String(s.cron ?? '')}] ${s.enabled ? 'enabled' : 'disabled'}${s.next_run ? ' next ' + String(s.next_run) : ''}` })
    }
    for (const l of logs) {
      out.push({ ts: new Date().toLocaleTimeString(), src: 'ws', msg: l })
    }
    return out
  }, [events, jobs, schedules, logs])

  const filtered = useMemo(() => {
    if (activeTab === 'tasks') return lines.filter((l) => l.src === 'job' || l.src === 'sched')
    if (activeTab === 'audit') return lines.filter((l) => l.src === 'audit')
    if (activeTab === 'errors') return lines.filter((l) => l.level === 'error' || /error|fail/i.test(l.msg))
    if (activeTab === 'http') return lines.filter((l) => /http|request|status/i.test(l.msg))
    return lines
  }, [lines, activeTab])

  if (collapsed) {
    return (
      <div className="logdock collapsed" role="region" aria-label="Event log dock (collapsed)">
        <div className="logbar">
          <button className="btn-icon" onClick={() => setCollapsed(false)}
            title="Restore event log" aria-label="Restore event log">▲</button>
          <span className="logbar-label">Event log</span>
          <span className="right">
            {connected ? <span className="ws-connected" title="WebSocket connected">●</span> : <span className="ws-disconnected" title="WebSocket disconnected">○</span>}
            {' '}{new Date().toLocaleTimeString()}
          </span>
        </div>
      </div>
    )
  }

  return (
    <div className="logdock" role="region" aria-label="Event log dock">
      <div className="logtabs" role="tablist">
        {LOG_TABS.map((tab) => (
          <span key={tab.id} role="tab" aria-selected={activeTab === tab.id}
            className={activeTab === tab.id ? 'on' : ''} onClick={() => setActiveTab(tab.id)}>
            {tab.label}
          </span>
        ))}
        <span className="right">
          {connected ? <span className="ws-connected" title="WebSocket connected">●</span> : <span className="ws-disconnected" title="WebSocket disconnected">○</span>}
          {' '}{new Date().toLocaleTimeString()}
        </span>
      </div>
      <div className="log-toolbar">
        <button className="btn-icon" onClick={clearLogs} title="Clear logs">🗑️</button>
        <button className="btn-icon" onClick={() => setCollapsed(true)}
          title="Collapse event log" aria-label="Collapse event log">▼</button>
      </div>
      <pre className="log" role="log" aria-live="polite">
        {filtered.length === 0
          ? <div className="ts">No activity yet.</div>
          : filtered.map((l, i) => (
            <div key={i}>
              <span className="ts">{l.ts}</span> <span className={l.level === 'error' ? 'err' : undefined}>[{l.src}]</span> {l.msg}
              {l.status === 'running' && <span className="progressbar" title="running"><span /></span>}
              {l.status === 'queued' && <span className="tag">queued</span>}
            </div>
          ))}
      </pre>
    </div>
  )
}