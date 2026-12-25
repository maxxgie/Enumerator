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

  // Persist position
  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(pos)) } catch { /* ignore */ }
  }, [pos])

  // Drag handlers
  const onDragStart = (e: React.MouseEvent) => {
    e.preventDefault()
    dragging.current = { startX: e.clientX, startY: e.clientY, origX: pos.x, origY: pos.y }
    const onMove = (ev: MouseEvent) => {
      if (!dragging.current) return
      const dx = ev.clientX - dragging.current.startX
      const dy = ev.clientY - dragging.current.startY
      setPos({ x: dragging.current.origX + dx, y: dragging.current.origY + dy })
    }
    const onUp = () => {
      dragging.current = null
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

  // Listen for external show event
  useEffect(() => {
    const handler = () => setVisible(true)
    window.addEventListener('show-scan-miniplayer', handler)
    return () => window.removeEventListener('show-scan-miniplayer', handler)
  }, [])

  if (!visible || !isRunning) return null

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
        <span>{minimized ? '▶' : `Scan ${progress}%`}</span>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onClick={(e) => { e.stopPropagation(); setMinimized((m) => !m) }}
            style={{ background: 'transparent', border: 'none', color: '#fff', cursor: 'pointer', fontSize: 11, padding: 0 }}
          >
            {minimized ? '▴' : '▾'}
          </button>
          <button
            type="button"
            onClick={(e) => { e.stopPropagation(); setVisible(false) }}
            style={{ background: 'transparent', border: 'none', color: '#fff', cursor: 'pointer', fontSize: 11, padding: 0 }}
          >
            ×
          </button>
        </div>
      </div>
      {!minimized && (
        <div style={{ padding: '8px 10px' }}>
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
        </div>
      )}
    </div>
  )
}
