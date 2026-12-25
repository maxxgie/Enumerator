import React from 'react'
import { useCallback } from 'react'
import { useDockLayout, DockRegion } from '../hooks/useDockLayout'

interface DockLayoutProps {
  panels: Record<string, React.ReactNode>
  centerContent: React.ReactNode
}



export function DockLayout({ panels, centerContent }: DockLayoutProps) {
  const { layout, dragging, setDragging, overRegion, setOverRegion, movePanel, setLayout } = useDockLayout()

  const handleDragStart = (panelId: string) => (e: React.DragEvent) => {
    e.dataTransfer.setData('text/plain', panelId)
    e.dataTransfer.effectAllowed = 'move'
    setDragging({ region: 'center', handleIndex: -1 })
  }
  const handleDragEnd = () => {
    setDragging(null)
    setOverRegion(null)
  }

  const handleDragOver = (region: DockRegion) => (e: React.DragEvent) => {
    if (!dragging) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'move'
    setOverRegion(region)
  }
  const handleDragLeave = (region: DockRegion) => () => {
    if (overRegion === region) setOverRegion(null)
  }
  const handleDrop = (region: DockRegion) => (e: React.DragEvent) => {
    e.preventDefault()
    const panelId = e.dataTransfer.getData('text/plain') || (dragging ? '' : '')
    if (panelId && panelId !== 'content') {
      movePanel(panelId, region)
    }
    setOverRegion(null)
    setDragging(null)
  }

  // Resize handler between panels within a region.
  const startResize = useCallback((region: DockRegion, handleIdx: number) => (e: React.MouseEvent) => {
    e.preventDefault()
    const container = (e.currentTarget as HTMLElement).parentElement
    if (!container) return
    const rect = container.getBoundingClientRect()
    const isVertical = region === 'left' || region === 'right'
    const total = isVertical ? rect.height : rect.width
    const regionLayout = layout[region]
    const sizes = [...regionLayout.sizes]
    const minPct = 8
    const onMouseMove = (ev: MouseEvent) => {
      const pos = isVertical
        ? (ev.clientY - rect.top)
        : (ev.clientX - rect.left)
      const pct = (pos / total) * 100
      // Recompute the two panel sizes around handleIdx so total stays 100.
      const before = sizes.slice(0, handleIdx + 1).reduce((a, b) => a + b, 0) - sizes[handleIdx + 1]
      const combined = sizes[handleIdx] + sizes[handleIdx + 1]
      const newLeft = Math.min(Math.max(pct - before, minPct), combined - minPct)
      const newSizes = [...sizes]
      newSizes[handleIdx] = newLeft
      newSizes[handleIdx + 1] = combined - newLeft
      setLayout((prev) => ({
        ...prev,
        [region]: { panels: [...prev[region].panels], sizes: newSizes },
      }))
    }
    const onMouseUp = () => {
      document.removeEventListener('mousemove', onMouseMove)
      document.removeEventListener('mouseup', onMouseUp)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    document.body.style.cursor = isVertical ? 'row-resize' : 'col-resize'
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMouseMove)
    document.addEventListener('mouseup', onMouseUp)
  }, [layout])


  const renderRegion = (region: DockRegion) => {
    const regionLayout = layout[region]
    const ids = regionLayout.panels
    const sizes = regionLayout.sizes
    const isOver = overRegion === region
    const isVertical = region === 'left' || region === 'right'

    return (
      <div
        className={`dock-region dock-region-${region}${isOver ? ' dock-region-over' : ''}`}
        onDragOver={handleDragOver(region)}
        onDragLeave={handleDragLeave(region)}
        onDrop={handleDrop(region)}
      >
        {ids.map((id, idx) => {
          if (id === 'content') {
            return (
              <div key="content" className="dock-content" style={{ flex: sizes[idx] ?? 1 }}>
                {centerContent}
              </div>
            )
          }
          const node = panels[id]
          if (!node) return null
          return (
            <React.Fragment key={id}>
              <div
                className="dock-panel"
                draggable
                onDragStart={handleDragStart(id)}
                onDragEnd={handleDragEnd}
                style={{ flex: sizes[idx] ?? 1, display: 'flex', flexDirection: 'column', minHeight: 0, minWidth: 0 }}
              >
                <div className="dock-panel-handle" title="Drag to dock">⠿ {id}</div>
                <div className="dock-panel-body">{node}</div>
              </div>
              {idx < ids.length - 1 && (
                <div
                  className={`dock-resize-handle ${isVertical ? 'vertical' : 'horizontal'}`}
                  onMouseDown={startResize(region, idx)}
                />
              )}
            </React.Fragment>
          )
        })}
        {ids.length === 0 && region !== 'center' && (
          <div className="dock-region-empty">Drop here</div>
        )}
      </div>
    )
  }

  return (
    <div className="dock-grid">
      <div className="dock-top">{renderRegion('top')}</div>
      <div className="dock-left">{renderRegion('left')}</div>
      <div className="dock-center">{renderRegion('center')}</div>
      <div className="dock-right">{renderRegion('right')}</div>
      <div className="dock-bottom">{renderRegion('bottom')}</div>
    </div>
  )
}
