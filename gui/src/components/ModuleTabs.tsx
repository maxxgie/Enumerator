import { getModulesForNav, navigation } from '../data/navigation'
import { useAppStore } from '../store/appStore'
import { canAccess } from '../auth/permissions'

interface ModuleTabsProps {
  mainTabId: string
  activeModule: string
  onModuleChange: (moduleId: string) => void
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

export function ModuleTabs({ mainTabId, activeModule, onModuleChange }: ModuleTabsProps) {
  const modules = getModulesForNav(mainTabId)
  const role = useAppStore((s) => s.user?.role)

  if (modules.length <= 1) return null

  const nav = navigation.find((n) => n.id === mainTabId)

  if (nav?.groups?.length) {
    const byId = new Map(modules.map((m) => [m.id, m]))
    const groupedIds = new Set(nav.groups.flatMap((g) => g.modules))
    const ungrouped = modules.filter((m) => !groupedIds.has(m.id))

    return (
      <div
        className="modtabs"
        role="tablist"
        aria-label="Module navigation"
        style={{ display: 'flex', flexWrap: 'wrap', gap: 4, padding: '2px 4px', alignItems: 'center' }}
      >
        {nav.groups.map((group) => {
          const mods = group.modules.flatMap((id) => {
            const mod = byId.get(id)
            return mod ? [mod] : []
          })
          if (mods.length === 0) return null
          return (
            <span key={group.label} style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
              <span style={{ fontSize: 9, color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: '.4px' }}>
                {group.label}
              </span>
              {mods.map((mod) => {
                const allowed = canAccess(role, mainTabId, mod.id)
                return (
                  <button
                    key={mod.id}
                    type="button"
                    role="tab"
                    aria-selected={activeModule === mod.id}
                    disabled={!allowed}
                    style={chipStyle(activeModule === mod.id)}
                    onClick={() => allowed && onModuleChange(mod.id)}
                  >
                    {mod.label}
                  </button>
                )
              })}
            </span>
          )
        })}
        {ungrouped.length > 0 && (
          <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
            {ungrouped.map((mod) => {
              const allowed = canAccess(role, mainTabId, mod.id)
              return (
                <button
                  key={mod.id}
                  type="button"
                  role="tab"
                  aria-selected={activeModule === mod.id}
                  disabled={!allowed}
                  style={chipStyle(activeModule === mod.id)}
                  onClick={() => allowed && onModuleChange(mod.id)}
                >
                  {mod.label}
                </button>
              )
            })}
          </span>
        )}
      </div>
    )
  }

  return (
    <div
      className="modtabs"
      role="tablist"
      aria-label="Module navigation"
      style={{ display: 'flex', flexWrap: 'wrap', gap: 4, padding: '2px 4px', alignItems: 'center' }}
    >
      {modules.map((mod) => {
        const allowed = canAccess(role, mainTabId, mod.id)
        return (
          <button
            key={mod.id}
            type="button"
            role="tab"
            aria-selected={activeModule === mod.id}
            disabled={!allowed}
            style={chipStyle(activeModule === mod.id)}
            onClick={() => allowed && onModuleChange(mod.id)}
          >
            {mod.label}
          </button>
        )
      })}
    </div>
  )
}