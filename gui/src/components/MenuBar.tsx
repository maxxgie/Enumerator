import { navigation } from '../data/navigation'

interface MenuBarProps {
  activeTab: string
  onTabChange: (tabId: string) => void
}

export function MenuBar({ activeTab, onTabChange }: MenuBarProps) {
  return (
    <div className="menubar" role="menubar">
      {navigation.map((nav) => (
        <button
          key={nav.id}
          role="menuitem"
          onClick={() => onTabChange(nav.id)}
          className={activeTab === nav.id ? 'active' : ''}
          style={{ background: activeTab === nav.id ? 'var(--burp)' : 'none', color: activeTab === nav.id ? '#fff' : '#E2E2E2' }}
        >
          {nav.label}
        </button>
      ))}
      <div className="grow" />
      <div className="hint">
        <kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>Ctrl</kbd>+<kbd style={{ marginRight: '6px', padding: '1px 4px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px', fontSize: '10px' }}>K</kbd> Command palette
      </div>
    </div>
  )
}