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
    <div className="tabs" role="tablist" aria-label="Main navigation">
      {navigation.map((nav) => {
        const allowed = canAccess(role, nav.id, nav.modules[0]?.id)
        return (
          <button
            key={nav.id}
            role="tab"
            aria-selected={activeTab === nav.id}
            disabled={!allowed}
            title={allowed ? undefined : 'Your role cannot access this section'}
            onClick={() => allowed && onTabChange(nav.id)}
            className={activeTab === nav.id ? 'active' : ''}
            style={{ opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed' }}
          >
            {nav.label}
            <span className="n">{nav.modules.length}</span>
          </button>
        )
      })}
    </div>
  )
}