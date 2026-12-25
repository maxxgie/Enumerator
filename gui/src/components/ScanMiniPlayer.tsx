import React, { useState, useEffect, useRef } from 'react'
import { useApi } from '../hooks/useApi'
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

  // Reset visible when a new scan starts
  useEffect(() => {
    if (isRunning) setVisible(true)
  }, [isRunning])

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
        <span>{minimized ? '▶' : (isRunning ? `Scan ${progress}%` : 'Scan idle')}</span>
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
          {isRunning ? (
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
                <span>State: {state}</span>
                <span>Jobs: {jobs}</span>
              </div>
            </>
          ) : (
            <div style={{ fontSize: 11, color: 'rgba(255,255,255,0.5)' }}>
              No scan running — drag me anywhere. I will show when a scan starts.
            </div>
          )}
        </div>
      )}
    </div>
  )
}
