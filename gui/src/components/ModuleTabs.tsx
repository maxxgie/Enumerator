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

  if (modules.length <= 1) return <div className="tabs modtabs" style={{ minHeight: '28px' }} />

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

    const groups = nav.groups.map((group) => {
      const mods = group.modules.flatMap((id) => {
        const mod = byId.get(id)
        return mod ? [mod] : []
      })
      const accessible = mods.filter((m) => canAccess(role, mainTabId, m.id))
      return { ...group, mods, accessible }
    })

    const activeGroup = groups.find((g) => g.mods.some((m) => m.id === activeModule)) ?? null
    const activeGroupMods = activeGroup
      ? activeGroup.mods
      : ungrouped.length
        ? ungrouped
        : groups[0]?.mods ?? []

    return (
      <div className="tabs modtabs grouped" aria-label="Module navigation">
        <div className="modgroup-tabs" role="tablist" aria-label="Module groups">
          {groups.map((group) => {
            const isActive = group.label === activeGroup?.label
            const allowed = group.accessible.length > 0
            const target = group.accessible[0]
            return (
              <button
                key={group.label}
                role="tab"
                aria-selected={isActive}
                disabled={!allowed}
                title={allowed ? undefined : 'Your role cannot access this group'}
                onClick={() => {
                  if (!allowed || isActive || !target) return
                  onModuleChange(target.id)
                }}
                className={isActive ? 'grouptab active' : 'grouptab'}
                style={{ opacity: allowed ? 1 : 0.4, cursor: allowed ? 'pointer' : 'not-allowed' }}
              >
                {group.label}
                <span className="n">{group.mods.length}</span>
              </button>
            )
          })}
        </div>
        <div className="modgroup-row" role="tablist" aria-label="Modules">
          {activeGroupMods.map(renderButton)}
        </div>
      </div>
    )
  }

  return (
    <div className="tabs modtabs" role="tablist" aria-label="Module navigation">
      {modules.map(renderButton)}
    </div>
  )
}
