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
  return (
    <div className="subtabs" role="tablist">
      {subtabs.map((subtab) => {
        const allowed = canAccess(role, undefined, moduleId, subtab.id)
        return (
          <button
            key={subtab.id}
            role="tab"
            aria-selected={activeId === subtab.id}
            disabled={!allowed}
            title={allowed ? undefined : 'Your role cannot access this subtab'}
            className={activeId === subtab.id ? 'active' : ''}
            style={{ opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed' }}
            onClick={() => allowed && onChange(subtab.id)}
          >
            {subtab.label}
          </button>
        )
      })}
    </div>
  )
}