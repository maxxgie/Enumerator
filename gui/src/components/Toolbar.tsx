import { getModule } from '../data/navigation'

interface ToolbarProps {
  moduleId: string
  onAction: (action: string) => void
}

const COMMON_ACTIONS = [
  'Start', 'Stop', 'Pause', 'Resume', 'Refresh', 'Export', 'Clear', 'History'
]

export function Toolbar({ moduleId, onAction }: ToolbarProps) {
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
      <div className="chip"><b>Scope:</b> example.com</div>
      <div className="chip"><b>Auth:</b> None</div>
      <div className="chip"><b>Rate:</b> 10 req/s</div>
      <div className="spacer" />
      <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
        <input
          type="search"
          placeholder="Global search (Ctrl+K)..."
          style={{ width: '280px', padding: '3px 8px', fontSize: '11px' }}
          aria-label="Global search"
        />
        <button className="ghost" onClick={() => onAction('search')}>Search</button>
      </div>
      <span className="sep" />
      <button className="ghost" onClick={() => onAction('notifications')}>Notifications</button>
      <button className="ghost" onClick={() => onAction('settings')}>Settings</button>
      <button className="ghost" onClick={() => onAction('logout')}>Logout</button>
    </div>
  )
}