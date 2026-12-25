import { getModule } from '../data/navigation'
import { RecentItems } from './RecentItems'

interface ToolbarProps {
  moduleId: string
  onAction: (action: string) => void
  programs?: Array<{ id: number; name: string; status?: string }>
  activeProgramId?: number | null
  activeProgramName?: string | null
  onSelectProgram?: (id: number, name: string) => void
  onNewProject?: () => void
  userName?: string
  userRole?: string
  rateLimit?: number | null
}

const COMMON_ACTIONS = [
  'Start', 'Stop', 'Pause', 'Resume', 'Refresh', 'Export', 'Clear', 'History'
]

export function Toolbar({ moduleId, onAction, programs = [], activeProgramId, activeProgramName, onSelectProgram, onNewProject, userName, userRole, rateLimit }: ToolbarProps) {
  const module = getModule(moduleId)
  const primaryAction = module?.primary_action

  return (
    <div className="toolbar" role="toolbar">
      <div style={{ display: 'flex', gap: '5px', alignItems: 'center' }}>
        {COMMON_ACTIONS.map((action) => (
          <button
            key={action}
            className={action === 'Start' ? 'primary' : ''}
            onClick={() => onAction(action)}
          >
            {action}
          </button>
        ))}
        {primaryAction && (
          <>
            <span className="sep" />
            <button className="primary" onClick={() => onAction(primaryAction)}>
              {primaryAction}
            </button>
          </>
        )}
      </div>
      <span className="sep" />
      <div className="chip">
        <b>Project:</b>
        <select
          value={activeProgramId ?? ''}
          title={activeProgramName || 'Select project'}
          onChange={(e) => {
            const id = Number(e.target.value)
            const p = programs.find((x) => x.id === id)
            if (p) onSelectProgram?.(p.id, p.name)
          }}
          style={{ marginLeft: '4px', maxWidth: '220px' }}
        >
          {programs.length === 0 && <option value="">No project</option>}
          {programs.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        <button className="ghost" style={{ marginLeft: '6px' }} onClick={onNewProject}>New Project</button>
      </div>
      <div className="chip"><b>Auth:</b> {userName ? `${userName} (${userRole || 'viewer'})` : '—'}</div>
      <div className="chip"><b>Rate:</b> {rateLimit != null ? `${rateLimit} req/s` : '—'}</div>
      <div className="spacer" />
      <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
        <input
          type="search"
          placeholder="Global search (Ctrl+K)..."
          style={{ width: '280px', padding: '3px 8px', fontSize: '11px' }}
          aria-label="Global search"
          onKeyDown={(e) => { if (e.key === 'Enter') onAction('search') }}
        />
        <button className="ghost" onClick={() => onAction('search')}>Search</button>
      </div>
      <span className="sep" />
      <RecentItems />
      <button className="ghost" onClick={() => window.dispatchEvent(new CustomEvent('show-scan-miniplayer'))} title="Show Scan Mini Player">Mini Player</button>
      <button className="ghost" onClick={() => onAction('notifications')}>Notifications</button>
      <button className="ghost" onClick={() => onAction('bookmarks')}>Bookmarks</button>
      <button className="ghost" onClick={() => onAction('compare')}>Compare</button>
      <button className="ghost" onClick={() => window.dispatchEvent(new CustomEvent('toggle-report-builder'))} title="Show/hide Report Builder panel">Report Builder</button>
      <button className="ghost" onClick={() => onAction('reset-layout')}>Reset Layout</button>
      <button className="ghost" onClick={() => onAction('settings')}>Settings</button>
      <button className="ghost" onClick={() => onAction('logout')}>Logout</button>
    </div>
  )
}