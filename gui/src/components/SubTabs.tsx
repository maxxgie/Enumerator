import { Subtab } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface SubTabsProps {
  subtabs: Subtab[]
  activeId: string
  onChange: (id: string) => void
  moduleId?: string
}

export function SubTabs({ subtabs, activeId, onChange, moduleId }: SubTabsProps) {
  const role = useAppStore((s) => s.user?.role)
  const allowedSubtabs = subtabs.filter((subtab) => canAccess(role, undefined, moduleId, subtab.id))
  if (allowedSubtabs.length <= 1 && subtabs.length <= 1) {
    // Nothing to choose between; render nothing to reclaim space.
    return null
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