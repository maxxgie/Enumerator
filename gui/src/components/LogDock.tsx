import { useState, useMemo } from 'react'
import { useLogWebSocket } from '../hooks/useWebSocket'

const LOG_TABS = [
  { id: 'events', label: 'Event log' },
  { id: 'tasks', label: 'Tasks' },
  { id: 'http', label: 'HTTP history' },
  { id: 'errors', label: 'Errors' },
  { id: 'audit', label: 'Audit' }
]

const SAMPLE_LOGS = [
  '[12:34:56] [recon] Passive discovery started for example.com',
  '[12:34:58] [dns] Resolved api.example.com → 192.0.2.1',
  '[12:35:01] [crawl] Crawl job #42 started with seed https://app.example.com',
  '[12:35:12] [scan] Security check "tls" queued for api.example.com:443',
  '[12:35:15] [scan] Security check "csp" completed for app.example.com',
  '[12:35:22] [warn] Rate limit approached for crt.sh (45/50 req/min)',
  '[12:35:30] [error] DNS resolution failed for stale.example.com: NXDOMAIN',
  '[12:35:45] [audit] User admin ran "Run All Checks" on program example.com'
]

function formatLogLine(line: string) {
  const ts = line.slice(0, 9)
  const rest = line.slice(10)
  if (line.includes('[warn]')) {
    return <div key={line}><span className="ts">{ts}</span> <span className="warn">{rest}</span></div>
  }
  if (line.includes('[error]')) {
    return <div key={line}><span className="ts">{ts}</span> <span className="err">{rest}</span></div>
  }
  return <div key={line}><span className="ts">{ts}</span> {rest}</div>
}

export function LogDock() {
  const [activeTab, setActiveTab] = useState('events')
  const { connected, logs, clearLogs } = useLogWebSocket()

  const allLogs = useMemo(() => {
    const wsLogs = logs.length > 0 ? logs : SAMPLE_LOGS
    return wsLogs
  }, [logs])

  // Filter logs by tab (simple filtering based on keywords)
  const filteredLogs = useMemo(() => {
    if (activeTab === 'events') return allLogs
    if (activeTab === 'tasks') return allLogs.filter(l => /task|job|crawl|queue/i.test(l))
    if (activeTab === 'http') return allLogs.filter(l => /http|request|response|status/i.test(l))
    if (activeTab === 'errors') return allLogs.filter(l => /\[error\]|\[err\]|failed|error/i.test(l))
    if (activeTab === 'audit') return allLogs.filter(l => /\[audit\]|user|admin|ran/i.test(l))
    return allLogs
  }, [allLogs, activeTab])

  return (
    <div className="logdock" role="region" aria-label="Event log dock">
      <div className="logtabs" role="tablist">
        {LOG_TABS.map((tab) => (
          <span
            key={tab.id}
            role="tab"
            aria-selected={activeTab === tab.id}
            className={activeTab === tab.id ? 'on' : ''}
            onClick={() => setActiveTab(tab.id)}
          >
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
      </div>
      <pre className="log" role="log" aria-live="polite">
        {filteredLogs.map((line) => formatLogLine(line))}
      </pre>
    </div>
  )
}