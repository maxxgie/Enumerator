import { WorkspaceTab } from '../hooks/useWorkspaceTabs'

interface WorkspaceTabsProps {
  tabs: WorkspaceTab[]
  activePath: string
  onSelect: (path: string) => void
  onClose: (path: string) => void
  onCloseOthers: (path: string) => void
  onCloseAll: () => void
}

export function WorkspaceTabs({ tabs, activePath, onSelect, onClose, onCloseOthers, onCloseAll }: WorkspaceTabsProps) {
  if (tabs.length === 0) return null
  return (
    <div className="workspace-tabs" role="tablist" aria-label="Open workspaces">
      {tabs.map((t) => (
        <div
          key={t.path}
          className={`workspace-tab ${t.path === activePath ? 'active' : ''}`}
          role="tab"
          aria-selected={t.path === activePath}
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