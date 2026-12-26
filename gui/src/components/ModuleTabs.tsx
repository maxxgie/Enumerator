import { getModulesForNav, navigation } from '../data/navigation'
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

  const nav = navigation.find((n) => n.id === mainTabId)

  // Build grouped option list when groups exist.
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
    }).filter((g) => g.mods.length > 0)

    return (
      <div className="tabs modtabs" style={{ padding: '4px 6px', gap: 6, alignItems: 'center', flexWrap: 'wrap' }} aria-label="Module navigation">
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
          <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Module</span>
          <select
            value={activeModule}
            aria-label="Module selector"
            onChange={(e) => onModuleChange(e.target.value)}
            style={{ minWidth: 220 }}
          >
            {groups.map((group) => (
              <optgroup key={group.label} label={group.label}>
                {group.mods.map((mod) => {
                  const allowed = canAccess(role, mainTabId, mod.id)
                  return (
                    <option key={mod.id} value={mod.id} disabled={!allowed}>
                      {mod.label}
                    </option>
                  )
                })}
              </optgroup>
            ))}
            {ungrouped.length > 0 && (
              <optgroup label="Other">
                {ungrouped.map((mod) => {
                  const allowed = canAccess(role, mainTabId, mod.id)
                  return (
                    <option key={mod.id} value={mod.id} disabled={!allowed}>
                      {mod.label}
                    </option>
                  )
                })}
              </optgroup>
            )}
          </select>
        </label>
      </div>
    )
  }

  return (
    <div className="tabs modtabs" style={{ padding: '4px 6px' }} aria-label="Module navigation">
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
        <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Module</span>
        <select
          value={activeModule}
          aria-label="Module selector"
          onChange={(e) => onModuleChange(e.target.value)}
          style={{ minWidth: 220 }}
        >
          {modules.map((mod) => {
            const allowed = canAccess(role, mainTabId, mod.id)
            return (
              <option key={mod.id} value={mod.id} disabled={!allowed}>
                {mod.label}
              </option>
            )
          })}
        </select>
      </label>
    </div>
  )
}