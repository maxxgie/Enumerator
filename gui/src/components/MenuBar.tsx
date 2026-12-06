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
    <div className="menubar" role="menubar">
      {navigation.map((nav) => {
        const allowed = canAccess(role, nav.id, nav.modules[0]?.id)
        return (
        <button
          key={nav.id}
          role="menuitem"
          disabled={!allowed}
          title={allowed ? undefined : 'Your role cannot access this section'}
          onClick={() => allowed && onTabChange(nav.id)}
          className={activeTab === nav.id ? 'active' : ''}
          style={{ background: activeTab === nav.id ? 'var(--burp)' : 'none', color: activeTab === nav.id ? '#fff' : '#E2E2E2', opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed' }}
        >
          {nav.label}
        </button>
        )
      })}
      <div className="grow" />
      <div className="hint">
        <kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>Ctrl</kbd>+<kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>K</kbd> Command palette
      </div>
    </div>
  )
}