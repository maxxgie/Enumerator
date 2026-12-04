import { navigation } from '../data/navigation'

interface MainTabsProps {
  activeTab: string
  onTabChange: (tabId: string) => void
}

export function MainTabs({ activeTab, onTabChange }: MainTabsProps) {
  return (
    <div className="tabs" role="tablist" aria-label="Main navigation">
      {navigation.map((nav) => (
        <button
          key={nav.id}
          role="tab"
          aria-selected={activeTab === nav.id}
          onClick={() => onTabChange(nav.id)}
          className={activeTab === nav.id ? 'active' : ''}
        >
          {nav.label}
          <span className="n">{nav.modules.length}</span>
        </button>
      ))}
    </div>
  )
}