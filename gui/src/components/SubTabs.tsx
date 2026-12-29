import { Subtab } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface SubTabsProps {
  subtabs: Subtab[]
  activeId: string
  onChange: (id: string) => void
  moduleId?: string
  variant?: 'default' | 'recon'
}

export function SubTabs({ subtabs, activeId, onChange, moduleId, variant = 'default' }: SubTabsProps) {
  const role = useAppStore((s) => s.user?.role)
  const allowedSubtabs = subtabs.filter((subtab) => canAccess(role, undefined, moduleId, subtab.id))
  if (allowedSubtabs.length <= 1 && subtabs.length <= 1) {
    // Nothing to choose between; render nothing to reclaim space.
    return null
  }
  if (variant === 'recon') {
    return (
      <div className="recon-subnav">
        <div className="recon-subtabs" role="tablist" aria-label="Target subtabs">
          {allowedSubtabs.map((subtab) => {
            const allowed = canAccess(role, undefined, moduleId, subtab.id)
            const active = subtab.id === activeId
            return (
              <button
                key={subtab.id}
                type="button"
                role="tab"
                aria-selected={active}
                disabled={!allowed}
                className={`recon-subtab-btn ${active ? 'active' : ''}`}
                onClick={() => allowed && onChange(subtab.id)}
              >
                {subtab.label}
              </button>
            )
          })}
        </div>
      </div>
    )
  }
  return (
    <div className="subtabs" role="tablist" style={{ padding: '3px 4px' }}>
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
        <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>View</span>
        <select
          value={activeId}
          aria-label="Sub-tab selector"
          onChange={(e) => onChange(e.target.value)}
          style={{ minWidth: 180 }}
        >
          {subtabs.map((subtab) => {
            const allowed = canAccess(role, undefined, moduleId, subtab.id)
            return (
              <option key={subtab.id} value={subtab.id} disabled={!allowed}>
                {subtab.label}
              </option>
            )
          })}
        </select>
      </label>
    </div>
  )
}