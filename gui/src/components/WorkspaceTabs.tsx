import { useState } from 'react'
import { WorkspaceTab } from '../hooks/useWorkspaceTabs'

interface WorkspaceTabsProps {
  tabs: WorkspaceTab[]
  activePath: string
  onSelect: (path: string) => void
  onClose: (path: string) => void
  onCloseOthers: (path: string) => void
  onCloseAll: () => void
  onReorder: (fromPath: string, toPath: string) => void
}

export function WorkspaceTabs({ tabs, activePath, onSelect, onClose, onCloseOthers, onCloseAll, onReorder }: WorkspaceTabsProps) {
  const [dragFrom, setDragFrom] = useState<string | null>(null)
  const [dragOver, setDragOver] = useState<string | null>(null)

  if (tabs.length === 0) return <div className="workspace-tabs" style={{ minHeight: '28px' }} />
  return (
    <div className="workspace-tabs" role="tablist" aria-label="Open workspaces">
      {tabs.map((t) => (
        <div
          key={t.path}
          className={`workspace-tab ${t.path === activePath ? 'active' : ''} ${dragOver === t.path ? 'drag-over' : ''}`}
          role="tab"
          aria-selected={t.path === activePath}
          draggable
          onDragStart={(e) => {
            e.dataTransfer.setData('text/plain', t.path)
            e.dataTransfer.effectAllowed = 'move'
            setDragFrom(t.path)
          }}
          onDragOver={(e) => {
            e.preventDefault()
            if (dragFrom && dragFrom !== t.path) setDragOver(t.path)
          }}
          onDragLeave={() => setDragOver(null)}
          onDrop={(e) => {
            e.preventDefault()
            const from = e.dataTransfer.getData('text/plain') || dragFrom
            if (from && from !== t.path) onReorder(from, t.path)
            setDragFrom(null)
            setDragOver(null)
          }}
          onDragEnd={() => { setDragFrom(null); setDragOver(null) }}
        >
          <button type="button" className="ws-label" onClick={() => onSelect(t.path)} title={t.path}>
            {t.label}
          </button>
          <button type="button" className="ws-close" aria-label={`Close ${t.label}`} onClick={(e) => { e.stopPropagation(); onClose(t.path) }}>
            ×
          </button>
        </div>
      ))}
      <div className="workspace-tabs-actions">
        <button type="button" className="ws-act" title="Close others" onClick={() => onCloseOthers(activePath)}>close others</button>
        <button type="button" className="ws-act" title="Close all" onClick={onCloseAll}>close all</button>
      </div>
    </div>
  )
}
