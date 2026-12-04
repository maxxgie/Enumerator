import { getModulesForNav } from '../data/navigation'

interface ModuleTabsProps {
  mainTabId: string
  activeModule: string
  onModuleChange: (moduleId: string) => void
}

export function ModuleTabs({ mainTabId, activeModule, onModuleChange }: ModuleTabsProps) {
  const modules = getModulesForNav(mainTabId)

  if (modules.length <= 1) return null

  return (
    <div className="tabs modtabs" role="tablist" aria-label="Module navigation">
      {modules.map((mod) => (
        <button
          key={mod.id}
          role="tab"
          aria-selected={activeModule === mod.id}
          onClick={() => onModuleChange(mod.id)}
          className={activeModule === mod.id ? 'active' : ''}
        >
          {mod.label}
        </button>
      ))}
    </div>
  )
}