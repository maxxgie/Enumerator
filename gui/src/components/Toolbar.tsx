import { useState } from 'react'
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

const MORE_ACTIONS = [
  { label: 'Search', action: 'search' },
  { label: 'Notifications', action: 'notifications' },
  { label: 'Bookmarks', action: 'bookmarks' },
  { label: 'Compare', action: 'compare' },
  { label: 'Report Builder', action: 'toggle-report-builder' },
  { label: 'Mini Player', action: 'show-scan-miniplayer' },
  { label: 'Reset Layout', action: 'reset-layout' },
  { label: 'Settings', action: 'settings' },
  { label: 'Logout', action: 'logout' },
]

export function Toolbar({ moduleId, onAction, programs = [], activeProgramId, activeProgramName, onSelectProgram, onNewProject, userName, userRole, rateLimit }: ToolbarProps) {
  const module = getModule(moduleId)
  const primaryAction = module?.primary_action
  const [scanOpen, setScanOpen] = useState(false)
  const [moreOpen, setMoreOpen] = useState(false)

  const btnStyle = { padding: '2px 6px', fontSize: '11px' }

  return (
    <div className="toolbar" role="toolbar" style={{ gap: 4, padding: '2px 6px' }}>
      <div style={{ position: 'relative', display: 'inline-block' }}>
        <button style={btnStyle} onClick={() => { setScanOpen((v) => !v); setMoreOpen(false) }}>
          Scan Controls ▾
        </button>
        {scanOpen && (
          <div style={{ position: 'absolute', top: '100%', left: 0, zIndex: 50, background: 'var(--chrome-2)', border: '1px solid var(--line)', borderRadius: 4, padding: 4, display: 'flex', flexDirection: 'column', gap: 2, minWidth: 140 }}>
            {COMMON_ACTIONS.map((action) => (
              <button key={action} style={btnStyle} className={action === 'Start' ? 'primary' : ''} onClick={() => { onAction(action); setScanOpen(false) }}>
                {action}
              </button>
            ))}
            {primaryAction && (
              <button style={btnStyle} className="primary" onClick={() => { onAction(primaryAction); setScanOpen(false) }}>
                {primaryAction}
              </button>
            )}
          </div>
        )}
      </div>
      <span className="sep" />
      <div className="chip" style={{ fontSize: '11px' }}>
        <b>Project:</b>
        <select
          value={activeProgramId ?? ''}
          title={activeProgramName || 'Select project'}
          onChange={(e) => {
            const id = Number(e.target.value)
            const p = programs.find((x) => x.id === id)
            if (p) onSelectProgram?.(p.id, p.name)
          }}
          style={{ marginLeft: '4px', maxWidth: '160px', fontSize: '11px' }}
        >
          {programs.length === 0 && <option value="">No project</option>}
          {programs.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        <button className="ghost" style={{ ...btnStyle, marginLeft: '4px' }} onClick={onNewProject}>New</button>
      </div>
      <div className="chip" style={{ fontSize: '11px' }}><b>Auth:</b> {userName ? `${userName} (${userRole || 'viewer'})` : '—'}</div>
      <div className="chip" style={{ fontSize: '11px' }}><b>Rate:</b> {rateLimit != null ? `${rateLimit} req/s` : '—'}</div>
      <div className="spacer" />
      <input
        type="search"
        placeholder="Search (Ctrl+K)..."
        style={{ width: '180px', padding: '2px 6px', fontSize: '11px' }}
        aria-label="Global search"
        onKeyDown={(e) => { if (e.key === 'Enter') onAction('search') }}
      />
      <span className="sep" />
      <RecentItems />
      <div style={{ position: 'relative', display: 'inline-block' }}>
        <button style={btnStyle} onClick={() => { setMoreOpen((v) => !v); setScanOpen(false) }}>
          More ▾
        </button>
        {moreOpen && (
          <div style={{ position: 'absolute', top: '100%', right: 0, zIndex: 50, background: 'var(--chrome-2)', border: '1px solid var(--line)', borderRadius: 4, padding: 4, display: 'flex', flexDirection: 'column', gap: 2, minWidth: 150 }}>
            {MORE_ACTIONS.map((item) => (
              <button key={item.action} style={btnStyle} onClick={() => {
                if (item.action === 'toggle-report-builder') window.dispatchEvent(new CustomEvent('toggle-report-builder'))
                else if (item.action === 'show-scan-miniplayer') window.dispatchEvent(new CustomEvent('show-scan-miniplayer'))
                else onAction(item.action)
                setMoreOpen(false)
              }}>
                {item.label}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}