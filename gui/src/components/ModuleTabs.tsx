import { getModulesForNav } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface ModuleTabsProps {
  mainTabId: string
  activeModule: string
  onModuleChange: (moduleId: string) => void
}

export function ModuleTabs({ mainTabId, activeModule, onModuleChange }: ModuleTabsProps) {
  const modules = getModulesForNav(mainTabId)
  const role = useAppStore((s) => s.user?.role)

  if (modules.length <= 1) return null

  return (
    <div className="tabs modtabs" role="tablist" aria-label="Module navigation">
      {modules.map((mod) => {
        const allowed = canAccess(role, mainTabId, mod.id)
        return (
          <button
            key={mod.id}
            role="tab"
            aria-selected={activeModule === mod.id}
            disabled={!allowed}
            title={allowed ? undefined : 'Your role cannot access this module'}
            onClick={() => allowed && onModuleChange(mod.id)}
            className={activeModule === mod.id ? 'active' : ''}
            style={{ opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed' }}
          >
            {mod.label}
          </button>
        )
      })}
    </div>
  )
}