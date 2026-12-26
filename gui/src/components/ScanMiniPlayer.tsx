import React, { useState, useEffect, useRef } from 'react'
import { useApi } from '../hooks/useApi'
import { useExecutionEvents } from '../hooks/useExecutionEvents'
import { useAppStore } from '../store/appStore'

const STORAGE_KEY = 'scan.miniplayer.pos'

interface Pos { x: number; y: number }

function loadPos(): Pos {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const p = JSON.parse(raw)
      if (typeof p?.x === 'number' && typeof p?.y === 'number') return p
    }
  } catch { /* ignore */ }
  return { x: 20, y: 80 }
}

export function ScanMiniPlayer() {
  const { fetchModuleMeta } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const { connected: liveConnected, events: executionEvents } = useExecutionEvents()
  const [status, setStatus] = useState<{ state?: string; progress?: number; jobs_running?: number } | null>(null)
  const [minimized, setMinimized] = useState(false)
  const [visible, setVisible] = useState(true)
  const [pos, setPos] = useState<Pos>(() => loadPos())
  const dragging = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null)
  const dragPosRef = useRef<Pos>({ x: 0, y: 0 })           // current drag position (no re-render per move)
  const rafRef = useRef<number | null>(null)                 // coalesced render via requestAnimationFrame

  // Persist position — also persists dragPosRef on drag end.
  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(pos)) } catch { /* ignore */ }
  }, [pos])

  // Poll dashboard meta
  useEffect(() => {
    if (activeProgramId == null) return
    let cancelled = false
    const poll = () => {
      fetchModuleMeta('dashboard', activeProgramId).then((m) => {
        if (cancelled) return
        setStatus(m?.status || null)
      })
    }
    poll()
    const interval = setInterval(poll, 2000)
    return () => { cancelled = true; clearInterval(interval) }
  }, [activeProgramId, fetchModuleMeta])

  // Drag handlers — only the title bar is draggable; buttons stop propagation.
  const onDragStart = (e: React.MouseEvent) => {
    e.preventDefault()
    dragging.current = { startX: e.clientX, startY: e.clientY, origX: pos.x, origY: pos.y }
    dragPosRef.current = { x: pos.x, y: pos.y }
    const onMove = (ev: MouseEvent) => {
      if (!dragging.current) return
      const dx = ev.clientX - dragging.current.startX
      const dy = ev.clientY - dragging.current.startY
      dragPosRef.current = { x: dragging.current.origX + dx, y: dragging.current.origY + dy }
      if (rafRef.current != null) return
      rafRef.current = requestAnimationFrame(() => {
        rafRef.current = null
        setPos(dragPosRef.current)
      })
    }
    const onUp = () => {
      dragging.current = null
      if (rafRef.current != null) {
        cancelAnimationFrame(rafRef.current)
        rafRef.current = null
        setPos(dragPosRef.current)            // commit final position
      }
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
      document.body.style.userSelect = ''
    }
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
  }

  const state = status?.state || 'idle'
  const progress = Math.round(status?.progress || 0)
  const jobs = status?.jobs_running ?? 0
  const isRunning = state === 'running' || state === 'busy' || jobs > 0

  // Buffered scheduler events for the latest run.
  const latestRunId = executionEvents.length > 0 ? executionEvents[executionEvents.length - 1].run_id : null
  const runEvents = latestRunId ? executionEvents.filter((e) => e.run_id === latestRunId) : []
  const lastStatus = [...runEvents].reverse().find((e) => e.kind === 'status')
  const liveLifecycle = lastStatus?.data?.lifecycle
  const liveStatusText = lastStatus
    ? String(liveLifecycle ?? lastStatus.data?.status ?? 'running')
    : null
  const liveFinal = lastStatus?.data?.final === true || liveLifecycle === 'completed' || liveLifecycle === 'failed'
  const liveRunning = runEvents.length > 0 && liveStatusText != null && !liveFinal
  const engineStatuses = new Map<string, string>()
  for (const e of runEvents) {
    if (e.kind !== 'status' || !e.engine_id) continue
    const value = e.data?.lifecycle ?? e.data?.status
    if (value != null && value !== '') engineStatuses.set(e.engine_id, String(value))
  }
  const liveLines = runEvents.flatMap((e) => {
    const d = e.data || {}
    const prefix = e.engine_id ? `[${e.engine_id}] ` : ''
    if (e.kind === 'stream') {
      if (typeof d.line === 'string') return [`${prefix}[${String(d.channel || 'stdout')}] ${d.line}`]
      if (d.finding != null) {
        const finding = typeof d.finding === 'string' ? d.finding : JSON.stringify(d.finding)
        return [`${prefix}[finding] ${finding}`]
      }
    }
    if (e.kind === 'log' && d.error != null) return [`${prefix}[log] ${String(d.error)}`]
    return []
  })

  // Reset visible when a new scan starts
  useEffect(() => {
    if (isRunning || liveRunning) setVisible(true)
  }, [isRunning, liveRunning])

  // Listen for external show event — show even when nothing is running yet.
  useEffect(() => {
    const handler = () => setVisible(true)
    window.addEventListener('show-scan-miniplayer', handler)
    return () => window.removeEventListener('show-scan-miniplayer', handler)
  }, [])

  if (!visible) return null

  // Shorthand: render the widget when visible. Show a paused/standby state
  // when nothing is running so the user can move it ready for the next scan.
  return (
    <div
      style={{
        position: 'fixed',
        left: pos.x,
        top: pos.y,
        zIndex: 9999,
        background: 'var(--chrome, #2a2a2a)',
        color: '#fff',
        borderRadius: 8,
        boxShadow: '0 4px 16px rgba(0,0,0,0.4)',
        fontSize: 12,
        minWidth: minimized ? 40 : 220,
        cursor: 'default',
        userSelect: 'none',
      }}
    >
      <div
        onMouseDown={onDragStart}
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '6px 10px',
          background: 'var(--burp, #ff6633)',
          borderRadius: minimized ? 8 : '8px 8px 0 0',
          cursor: 'grab',
          fontWeight: 600,
        }}
      >
        <span>{minimized ? '▶' : ((isRunning || liveRunning) ? `Scan ${progress}%` : 'Scan idle')}</span>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onMouseDown={(e) => e.stopPropagation()}
            onClick={() => setMinimized((m) => !m)}
            style={{ background: 'transparent', border: 'none', color: '#fff', cursor: 'pointer', fontSize: 11, padding: 0 }}
          >
            {minimized ? '▴' : '▾'}
          </button>
          <button
            type="button"
            onMouseDown={(e) => e.stopPropagation()}
            onClick={() => setVisible(false)}
            style={{ background: 'transparent', border: 'none', color: '#fff', cursor: 'pointer', fontSize: 11, padding: 0 }}
          >
            ×
          </button>
        </div>
      </div>
      {!minimized && (
        <div style={{ padding: '8px 10px' }}>
          {(isRunning || liveRunning) ? (
            <>
              <div style={{ marginBottom: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 2 }}>
                  <span>Progress</span>
                  <span>{progress}%</span>
                </div>
                <div style={{ height: 6, background: 'rgba(255,255,255,0.15)', borderRadius: 3, overflow: 'hidden' }}>
                  <div style={{ width: `${progress}%`, height: '100%', background: 'var(--burp, #ff6633)', borderRadius: 3, transition: 'width 0.3s' }} />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'rgba(255,255,255,0.7)' }}>
                <span>State: {liveStatusText || state}</span>
                <span>Jobs: {jobs}</span>
              </div>
            </>
          ) : runEvents.length === 0 ? (
            <div style={{ fontSize: 11, color: 'rgba(255,255,255,0.5)' }}>
              No scan running — drag me anywhere. I will show when a scan starts.
            </div>
          ) : null}
          {runEvents.length > 0 && (
            <div
              data-testid="live-scan-panel"
              style={{ marginTop: (isRunning || liveRunning) ? 6 : 0, borderTop: '1px solid rgba(255,255,255,0.15)', paddingTop: 6 }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'rgba(255,255,255,0.75)', marginBottom: 4 }}>
                <span>{lastStatus?.engine_id || 'engine'}: {liveStatusText || 'running'}</span>
                <span title={liveConnected ? 'Connected to execution bus' : 'Offline'}>{liveConnected ? '● live' : '○ offline'}</span>
              </div>
              {engineStatuses.size > 0 && (
                <div
                  data-testid="live-engine-statuses"
                  style={{ fontSize: 10, color: 'rgba(255,255,255,0.65)', marginBottom: 4 }}
                >
                  {Array.from(engineStatuses.entries()).map(([id, st]) => `${id}: ${st}`).join(' · ')}
                </div>
              )}
              <pre
                role="log"
                aria-label="Live scan output"
                style={{ margin: 0, maxHeight: 140, overflow: 'auto', fontSize: 10, lineHeight: 1.4, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
              >
                {liveLines.length > 0 ? liveLines.slice(-20).join('\n') : 'No output yet.'}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
