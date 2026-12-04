import { Subtab } from '../data/navigation'

interface SubTabsProps {
  subtabs: Subtab[]
  activeId: string
  onChange: (id: string) => void
}

export function SubTabs({ subtabs, activeId, onChange }: SubTabsProps) {
  return (
    <div className="subtabs" role="tablist">
      {subtabs.map((subtab) => (
        <button
          key={subtab.id}
          role="tab"
          aria-selected={activeId === subtab.id}
          className={activeId === subtab.id ? 'active' : ''}
          onClick={() => onChange(subtab.id)}
        >
          {subtab.label}
        </button>
      ))}
    </div>
  )
}