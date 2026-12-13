import { getModulesForNav, navigation } from '../data/navigation'
import type { Module } from '../data/navigation'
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

  const renderButton = (mod: Module) => {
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
  }

  const nav = navigation.find((n) => n.id === mainTabId)
  if (nav?.groups?.length) {
    const byId = new Map(modules.map((m) => [m.id, m]))
    const groupedIds = new Set(nav.groups.flatMap((g) => g.modules))
    const ungrouped = modules.filter((m) => !groupedIds.has(m.id))
    return (
      <div className="tabs modtabs grouped" role="tablist" aria-label="Module navigation">
        {ungrouped.map(renderButton)}
        {nav.groups.map((group) => (
          <span className="modgroup" key={group.label}>
            <span className="modgroup-label">{group.label}</span>
            {group.modules.flatMap((id) => {
              const mod = byId.get(id)
              return mod ? [mod] : []
            }).map(renderButton)}
          </span>
        ))}
      </div>
    )
  }

  return (
    <div className="tabs modtabs" role="tablist" aria-label="Module navigation">
      {modules.map(renderButton)}
    </div>
  )
}
