import { navigation } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface MainTabsProps {
  activeTab: string
  onTabChange: (tabId: string) => void
}

export function MainTabs({ activeTab, onTabChange }: MainTabsProps) {
  const role = useAppStore((s) => s.user?.role)
  return (
    <div className="tabs" role="tablist" aria-label="Main navigation" style={{ padding: '4px 6px' }}>
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
        <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Section</span>
        <select
          value={activeTab}
          aria-label="Section selector"
          onChange={(e) => onTabChange(e.target.value)}
          style={{ minWidth: 160 }}
        >
          {navigation.map((nav) => {
            const allowed = canAccess(role, nav.id, nav.modules[0]?.id)
            return (
              <option key={nav.id} value={nav.id} disabled={!allowed}>
                {nav.label}
              </option>
            )
          })}
        </select>
      </label>
    </div>
  )
}