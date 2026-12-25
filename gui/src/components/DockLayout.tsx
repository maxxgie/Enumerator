import React, { useState } from 'react'
import { useDockLayout, DockRegion } from '../hooks/useDockLayout'

interface DockLayoutProps {
  panels: Record<string, React.ReactNode>
  centerContent: React.ReactNode
}

export function DockLayout({ panels, centerContent }: DockLayoutProps) {
  const { layout, dragging, setDragging, movePanel } = useDockLayout()
  const [overRegion, setOverRegion] = useState<DockRegion | null>(null)

  const handleDragStart = (panelId: string) => (e: React.DragEvent) => {
    e.dataTransfer.setData('text/plain', panelId)
    e.dataTransfer.effectAllowed = 'move'
    setDragging(panelId)
  }
  const handleDragEnd = () => setDragging(null)

  const handleDragOver = (region: DockRegion) => (e: React.DragEvent) => {
    if (!dragging) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'move'
    setOverRegion(region)
  }
  const handleDragLeave = () => setOverRegion(null)
  const handleDrop = (region: DockRegion) => (e: React.DragEvent) => {
    e.preventDefault()
    const panelId = e.dataTransfer.getData('text/plain') || dragging
    if (panelId && panelId !== 'content') {
      movePanel(panelId, region)
    }
    setOverRegion(null)
    setDragging(null)
  }

  const renderRegion = (region: DockRegion) => {
    const ids = layout[region]
    const isOver = overRegion === region
    return (
      <div
        className={`dock-region dock-region-${region}${isOver ? ' dock-region-over' : ''}`}
        onDragOver={handleDragOver(region)}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop(region)}
      >
        {ids.map((id) => {
          if (id === 'content') {
            return <div key="content" className="dock-content">{centerContent}</div>
          }
          const node = panels[id]
          if (!node) return null
          return (
            <div key={id} className="dock-panel" draggable onDragStart={handleDragStart(id)} onDragEnd={handleDragEnd}>
              <div className="dock-panel-handle" title="Drag to dock">⠿ {id}</div>
              <div className="dock-panel-body">{node}</div>
            </div>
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
