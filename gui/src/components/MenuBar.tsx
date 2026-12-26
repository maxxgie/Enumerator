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
    <div className="menubar" role="menubar" style={{ height: '27px', gap: 8, alignItems: 'center', padding: '0 8px' }}>
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#E2E2E2', fontSize: 12 }}>
        <span style={{ fontSize: 10, textTransform: 'uppercase', letterSpacing: '.4px', color: '#9E9E9E' }}>Section</span>
        <select
          value={activeTab}
          aria-label="Section selector"
          onChange={(e) => onTabChange(e.target.value)}
          style={{ minWidth: 160, background: 'var(--chrome-3)', color: '#E2E2E2', border: '1px solid #262626' }}
        >
          {navigation.map((nav) => {
            const allowed = nav.modules.some((m) => canAccess(role, nav.id, m.id))
            return (
              <option key={nav.id} value={nav.id} disabled={!allowed}>
                {nav.label}
              </option>
            )
          })}
        </select>
      </label>
      <div className="grow" />
      <div className="hint">
        <kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>Ctrl</kbd>+<kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>K</kbd> Command palette
      </div>
    </div>
  )
}