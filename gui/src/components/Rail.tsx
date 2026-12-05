import { useAppStore } from '../store/appStore'

interface RailProps {
  activeModule: string
  onQuickLink: (link: string) => void
  programName?: string | null
  scopeCount?: number
}

const QUICK_LINKS = [
  { id: 'target:target', label: 'Target', icon: '🎯' },
  { id: 'target:assets', label: 'Scope', icon: '📋' },
  { id: 'overview:dashboard', label: 'Active Jobs', icon: '⚙️' },
  { id: 'findings:findings', label: 'Findings', icon: '🔍' },
  { id: 'findings:reports', label: 'Reports', icon: '📊' },
  { id: 'system:settings', label: 'Settings', icon: '⚙️' }
]

export function Rail({ onQuickLink, programName, scopeCount = 0 }: RailProps) {
  const theme = useAppStore((s) => s.theme)
  const setTheme = useAppStore((s) => s.setTheme)

  return (
    <aside className="rail" role="navigation" aria-label="Scope and quick links">
      <div className="rail-h">
        <span>Program <span className="n">{programName || 'No project'}</span></span>
      </div>
      <div className="rail-b">
        <div className="rail-label">Scope</div>
        <div className="tree">
          <div className="lvl0">{programName || 'No project selected'}</div>
          <div className="lvl1">{scopeCount} scope {scopeCount === 1 ? 'rule' : 'rules'}</div>
        </div>
      </div>
      <div className="rail-b">
        <div className="rail-label">Quick Links</div>
        {QUICK_LINKS.map((link) => (
          <a
            key={link.id}
            className="q"
            href="#"
            onClick={(e) => { e.preventDefault(); onQuickLink(link.id) }}
          >
            <span>{link.icon} {link.label}</span>
            <b>{link.id.split(':')[1]}</b>
          </a>
        ))}
      </div>
      <div className="rail-b" style={{ marginTop: 'auto', paddingTop: '8px', borderTop: '1px solid var(--line)' }}>
        <label className="check">
          <input type="checkbox" checked={theme === 'dark'} onChange={(e) => setTheme(e.target.checked ? 'dark' : 'light')} />
          Dark mode
        </label>
        <a
          className="q"
          href="#"
          style={{ marginTop: '6px', display: 'block' }}
          onClick={(e) => { e.preventDefault(); window.dispatchEvent(new CustomEvent('open-search')) }}
        >
          <span>Screen Index</span>
          <b>F1</b>
        </a>
      </div>
    </aside>
  )
}