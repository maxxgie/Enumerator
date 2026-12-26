import { Subtab } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface SubTabsProps {
  subtabs: Subtab[]
  activeId: string
  onChange: (id: string) => void
  moduleId?: string
}

const chipStyle = (active: boolean): React.CSSProperties => ({
  padding: '2px 8px',
  fontSize: '11px',
  border: '1px solid var(--line, #444)',
  borderRadius: 3,
  background: active ? 'var(--chrome-3, #3a3a3a)' : 'transparent',
  color: active ? '#fff' : 'var(--muted, #aaa)',
  cursor: 'pointer',
  whiteSpace: 'nowrap',
})

export function SubTabs({ subtabs, activeId, onChange, moduleId }: SubTabsProps) {
  const role = useAppStore((s) => s.user?.role)
  const allowedSubtabs = subtabs.filter((subtab) => canAccess(role, undefined, moduleId, subtab.id))
  if (allowedSubtabs.length <= 1 && subtabs.length <= 1) {
    return null
  }
  return (
    <div className="subtabs" role="tablist" style={{ display: 'flex', flexWrap: 'wrap', gap: 4, padding: '2px 4px', alignItems: 'center' }}>
      {subtabs.map((subtab) => {
        const allowed = canAccess(role, undefined, moduleId, subtab.id)
        return (
          <button
            key={subtab.id}
            type="button"
            role="tab"
            aria-selected={activeId === subtab.id}
            disabled={!allowed}
            style={chipStyle(activeId === subtab.id)}
            onClick={() => allowed && onChange(subtab.id)}
          >
            {subtab.label}
          </button>
        )
      })}
    </div>
  )
}