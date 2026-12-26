import React, { useEffect, useState } from 'react'
import { useDockLayout, DockRegion } from '../hooks/useDockLayout'

interface DockLayoutProps {
  panels: Record<string, React.ReactNode>
  centerContent: React.ReactNode
}

const RESIZE_MIN = 8
const RESIZE_MAX = 42

export function DockLayout({ panels, centerContent }: DockLayoutProps) {
  const {
    layout,
    overRegion,
    setOverRegion,
    movePanel,
    setBoundary,
    setRegionSizes,
    resetLayout,
    setLayout,
  } = useDockLayout()

  const [collapsed, setCollapsed] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem('dock.collapsed.v1')
      if (raw) {
        const parsed = JSON.parse(raw)
        if (parsed && typeof parsed === 'object') return parsed
      }
    } catch { /* ignore */ }
    return {}
  })

  useEffect(() => {
    try { localStorage.setItem('dock.collapsed.v1', JSON.stringify(collapsed)) } catch { /* ignore */ }
  }, [collapsed])

  const toggleCollapse = (panelId: string) => {
    setCollapsed((prev) => ({ ...prev, [panelId]: !prev[panelId] }))
  }

  const { boundaries } = layout
  const leftPct = boundaries.left
  const rightPct = boundaries.right
  const topPct = boundaries.top
  const bottomPct = boundaries.bottom

  const handleDragStart = (panelId: string) => (e: React.DragEvent) => {
    e.dataTransfer.setData('text/plain', panelId)
    e.dataTransfer.effectAllowed = 'move'
  }
  const handleDragOver = (region: DockRegion) => (_e: React.DragEvent) => {
    if (overRegion !== region) setOverRegion(region)
  }
  const handleDragLeave = (region: DockRegion) => () => {
    if (overRegion === region) setOverRegion(null)
  }
  const handleDrop = (region: DockRegion) => (e: React.DragEvent) => {
    e.preventDefault()
    const panelId = e.dataTransfer.getData('text/plain') || ''
    if (panelId && panelId !== 'content') {
      movePanel(panelId, region)
    }
    setOverRegion(null)
  }

  useEffect(() => {
    const handler = () => resetLayout()
    window.addEventListener('reset-dock-layout', handler)
    return () => window.removeEventListener('reset-dock-layout', handler)
  }, [resetLayout])

  useEffect(() => {
    const handler = () => {
      setLayout((prev) => {
        const next: any = {
          regions: {
            top: { panels: [...prev.regions.top.panels], sizes: [...prev.regions.top.sizes] },
            left: { panels: [...prev.regions.left.panels], sizes: [...prev.regions.left.sizes] },
            center: { panels: [...prev.regions.center.panels], sizes: [...prev.regions.center.sizes] },
            right: { panels: [...prev.regions.right.panels], sizes: [...prev.regions.right.sizes] },
            bottom: { panels: [...prev.regions.bottom.panels], sizes: [...prev.regions.bottom.sizes] },
          },
          boundaries: { ...prev.boundaries },
        }
        // Check if reportbuilder is in any region
        let found = false
        for (const r of ['top', 'left', 'center', 'right', 'bottom'] as any[]) {
          const idx = next.regions[r].panels.indexOf('reportbuilder')
          if (idx >= 0) {
            next.regions[r].panels.splice(idx, 1)
            next.regions[r].sizes.splice(idx, 1)
            found = true
          }
        }
        if (!found) {
          // Show: add to bottom
          next.regions.bottom.panels.push('reportbuilder')
          next.regions.bottom.sizes.push(50)
          if (next.boundaries.bottom === 0) next.boundaries.bottom = 18
        } else {
          // Collapse bottom boundary if empty
          if (next.regions.bottom.panels.length === 0) next.boundaries.bottom = 0
        }
        // Rebalance bottom sizes
        if (next.regions.bottom.panels.length > 0) {
          const per = 100 / next.regions.bottom.panels.length
          next.regions.bottom.sizes = Array(next.regions.bottom.panels.length).fill(per)
        }
        return next
      })
    }
    window.addEventListener('toggle-report-builder', handler)
    return () => window.removeEventListener('toggle-report-builder', handler)
  }, [setLayout])

  useEffect(() => {
    const handler = (e: Event) => {
      const detail = (e as CustomEvent).detail
      // Validate the incoming layout has the expected shape before applying.
      const isValid =
        detail &&
        typeof detail === 'object' &&
        detail.regions &&
        typeof detail.regions === 'object' &&
        detail.boundaries &&
        typeof detail.boundaries === 'object' &&
        typeof detail.boundaries.left === 'number' &&
        typeof detail.boundaries.right === 'number' &&
        typeof detail.boundaries.top === 'number' &&
        typeof detail.boundaries.bottom === 'number'
      if (isValid) {
        setLayout(detail as any)
      } else {
        resetLayout()
      }
    }
    window.addEventListener('apply-dock-layout', handler)
    return () => window.removeEventListener('apply-dock-layout', handler)
  }, [setLayout, resetLayout])

  const sideExists = (pct: number) => pct > 0 && pct < 45

  const startResizeHandle = (side: 'left' | 'right' | 'top' | 'bottom') => (e: React.MouseEvent) => {
    e.preventDefault()
    const startPct = side === 'left' ? leftPct : side === 'right' ? rightPct : side === 'top' ? topPct : bottomPct
    const dir = side === 'left' || side === 'right' ? 'horizontal' : 'vertical'
    const container = (e.currentTarget as HTMLElement).parentElement
    const rect = container ? container.getBoundingClientRect() : null
    const total = rect ? (dir === 'horizontal' ? rect.width : rect.height) : (dir === 'horizontal' ? window.innerWidth : window.innerHeight)
    const startX = e.clientX
    const startY = e.clientY
    const onMouseMove = (ev: MouseEvent) => {
      const delta = dir === 'horizontal' ? ev.clientX - startX : ev.clientY - startY
      const pctDelta = (delta / total) * 100
      const newPct = Math.max(RESIZE_MIN, Math.min(RESIZE_MAX, startPct + pctDelta))
      setBoundary(side, newPct)
    }
    const onMouseUp = () => {
      document.removeEventListener('mousemove', onMouseMove)
      document.removeEventListener('mouseup', onMouseUp)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    document.body.style.cursor = dir === 'horizontal' ? 'col-resize' : 'row-resize'
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMouseMove)
    document.addEventListener('mouseup', onMouseUp)
  }

  const startPanelResize = (region: DockRegion, idx: number) => (e: React.MouseEvent) => {
    e.preventDefault()
    e.stopPropagation()
    const regionEl = (e.currentTarget as HTMLElement).parentElement as HTMLElement | null
    const total = regionEl ? regionEl.getBoundingClientRect().height : window.innerHeight
    const sizes = [...layout.regions[region].sizes]
    const startA = sizes[idx] ?? 0
    const startB = sizes[idx + 1] ?? 0
    const pairTotal = startA + startB
    const startY = e.clientY
    const onMouseMove = (ev: MouseEvent) => {
      const delta = ev.clientY - startY
      const pctDelta = (delta / total) * 100
      let newA = Math.max(5, Math.min(pairTotal - 5, startA + pctDelta))
      let newB = pairTotal - newA
      const next = [...sizes]
      next[idx] = newA
      next[idx + 1] = newB
      setRegionSizes(region, next)
    }
    const onMouseUp = () => {
      document.removeEventListener('mousemove', onMouseMove)
      document.removeEventListener('mouseup', onMouseUp)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    document.body.style.cursor = 'row-resize'
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMouseMove)
    document.addEventListener('mouseup', onMouseUp)
  }

  const renderRegion = (region: DockRegion) => {
    const regionLayout = layout.regions[region]
    const ids = regionLayout.panels
    const sizes = regionLayout.sizes
    const isOver = overRegion === region

    return (
      <div
        className={`dock-region dock-region-${region}${isOver ? ' dock-region-over' : ''}`}
        onDragOver={handleDragOver(region)}
        onDragLeave={handleDragLeave(region)}
        onDrop={handleDrop(region)}
      >
        {ids.map((id, idx) => {
          const handle = idx > 0 ? (
            <div
              key={`resize-${id}`}
              className="dock-panel-resize-handle"
              style={{ height: 6, cursor: 'row-resize', background: 'var(--chrome-3, #3a3a3a)', flex: 'none' }}
              onMouseDown={startPanelResize(region, idx - 1)}
            />
          ) : null
          if (id === 'content') {
            return (
              <React.Fragment key="content">
                {handle}
                <div
                  className="dock-content"
                  style={{ flex: sizes[idx] ?? 1, overflow: 'auto' }}
                >
                  {centerContent}
                </div>
              </React.Fragment>
            )
          }
          const node = panels[id]
          if (!node) return null
          return (
            <React.Fragment key={id}>
              {handle}
              <div
                className="dock-panel"
                draggable
                onDragStart={handleDragStart(id)}
                style={{ flex: collapsed[id] ? 0 : (sizes[idx] ?? 1), display: 'flex', flexDirection: 'column', minHeight: 0, minWidth: 0, overflow: 'hidden' }}
              >
                <div className="dock-panel-handle" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span>⠿ {id}</span>
                  <div style={{ display: 'flex', gap: 2 }}>
                    <button
                      type="button"
                      onClick={(e) => { e.stopPropagation(); toggleCollapse(id) }}
                      style={{ background: 'transparent', border: 'none', color: '#e6e6e6', cursor: 'pointer', fontSize: '11px', padding: '0 4px' }}
                      aria-label={collapsed[id] ? 'Expand panel' : 'Collapse panel'}
                    >
                      {collapsed[id] ? '▸' : '▾'}
                    </button>
                    {id === 'reportbuilder' && (
                      <button
                        type="button"
                        onClick={(e) => { e.stopPropagation(); window.dispatchEvent(new CustomEvent('toggle-report-builder')) }}
                        style={{ background: 'transparent', border: 'none', color: '#e6e6e6', cursor: 'pointer', fontSize: '11px', padding: '0 4px' }}
                        aria-label="Hide Report Builder panel"
                        title="Hide Report Builder"
                      >
                        ×
                      </button>
                    )}
                  </div>
                </div>
                {!collapsed[id] && <div className="dock-panel-body">{node}</div>}
              </div>
            </React.Fragment>
          )
        })}
        {ids.length === 0 && region !== 'center' && null}
      </div>
    )
  }

  return (
    <div className="dock-grid" style={{
      position: 'relative',
      display: 'grid',
      gridTemplateColumns: `${leftPct}% 1fr ${rightPct}%`,
      gridTemplateRows: `${topPct}% 1fr ${bottomPct}%`,
      width: '100%',
      flex: 1,
      minHeight: 0,
      overflow: 'hidden',
    }}>
      {sideExists(leftPct) && layout.regions.left.panels.length > 0 && (
        <div
          className="dock-boundary-handle horizontal"
          title="Resize left"
          style={{ left: `calc(${leftPct}% - 2px)`, height: '100%', cursor: 'col-resize', zIndex: 5 }}
          onMouseDown={startResizeHandle('left')}
        />
      )}
      {sideExists(rightPct) && layout.regions.right.panels.length > 0 && (
        <div
          className="dock-boundary-handle horizontal"
          title="Resize right"
          style={{ right: `calc(${rightPct}% - 2px)`, height: '100%', cursor: 'col-resize', zIndex: 5 }}
          onMouseDown={startResizeHandle('right')}
        />
      )}
      {sideExists(topPct) && layout.regions.top.panels.length > 0 && (
        <div
          className="dock-boundary-handle vertical"
          title="Resize top"
          style={{ top: `calc(${topPct}% - 2px)`, width: '100%', cursor: 'row-resize', zIndex: 5 }}
          onMouseDown={startResizeHandle('top')}
        />
      )}
      {sideExists(bottomPct) && layout.regions.bottom.panels.length > 0 && (
        <div
          className="dock-boundary-handle vertical"
          title="Resize bottom"
          style={{ bottom: `calc(${bottomPct}% - 2px)`, width: '100%', cursor: 'row-resize', zIndex: 5 }}
          onMouseDown={startResizeHandle('bottom')}
        />
      )}
      {layout.regions.top.panels.length > 0 && <div className="dock-top">{renderRegion('top')}</div>}
      {layout.regions.left.panels.length > 0 && <div className="dock-left">{renderRegion('left')}</div>}
      <div className="dock-center">{renderRegion('center')}</div>
      {layout.regions.right.panels.length > 0 && <div className="dock-right">{renderRegion('right')}</div>}
      {layout.regions.bottom.panels.length > 0 && <div className="dock-bottom">{renderRegion('bottom')}</div>}
    </div>
  )
}
