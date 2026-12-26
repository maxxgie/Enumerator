import { navigation } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface MenuBarProps {
  activeTab: string
  onTabChange: (tabId: string) => void
}

export function MenuBar({ activeTab, onTabChange }: MenuBarProps) {
  const role = useAppStore((s) => s.user?.role)
  return (
    <div className="menubar" role="menubar" style={{ height: '27px', gap: 8, alignItems: 'center', padding: '0 8px', display: 'flex' }}>
      <div className="tabs" role="tablist" aria-label="Main navigation" style={{ display: 'flex', gap: 2, alignItems: 'center' }}>
        {navigation.map((nav) => {
          const allowed = nav.modules.some((m) => canAccess(role, nav.id, m.id))
          return (
            <button
              key={nav.id}
              role="tab"
              aria-selected={activeTab === nav.id}
              disabled={!allowed}
              title={allowed ? undefined : 'Your role cannot access this section'}
              onClick={() => allowed && onTabChange(nav.id)}
              className={activeTab === nav.id ? 'active' : ''}
              style={{ opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed', fontSize: 11, padding: '2px 8px' }}
            >
              {nav.label}
            </button>
          )
        })}
      </div>
      <div className="grow" />
      <div className="hint">
        <kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>Ctrl</kbd>+<kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>K</kbd> Command palette
      </div>
    </div>
  )
}
