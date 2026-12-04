interface RailProps {
  activeModule: string
  onQuickLink: (link: string) => void
}

const SCOPE_TREE = [
  { name: 'example.com', type: 'domain', children: [
    { name: 'api.example.com', type: 'host', children: [
      { name: 'api.example.com:443', type: 'endpoint' },
      { name: 'api.example.com:80', type: 'endpoint' }
    ]},
    { name: 'app.example.com', type: 'host', children: [
      { name: 'app.example.com:443', type: 'endpoint' }
    ]},
    { name: 'cdn.example.com', type: 'host', children: [
      { name: 'cdn.example.com:443', type: 'endpoint' }
    ]}
  ]},
  { name: 'test.example.com', type: 'domain', children: [
    { name: 'staging.example.com', type: 'host', children: [
      { name: 'staging.example.com:443', type: 'endpoint' }
    ]}
  ]}
]

const QUICK_LINKS = [
  { id: 'target:target', label: 'Target', icon: '🎯' },
  { id: 'target:assets', label: 'Scope', icon: '📋' },
  { id: 'overview:dashboard', label: 'Active Jobs', icon: '⚙️' },
  { id: 'findings:findings', label: 'Findings', icon: '🔍' },
  { id: 'findings:reports', label: 'Reports', icon: '📊' },
  { id: 'system:settings', label: 'Settings', icon: '⚙️' }
]

export function Rail({ activeModule, onQuickLink }: RailProps) {

  return (
    <aside className="rail" role="navigation" aria-label="Scope and quick links">
      <div className="rail-h">
        <span>Program <span className="n">example.com</span></span>
      </div>
      <div className="rail-b">
        <div className="rail-label">Scope</div>
        <div className="tree">
          {renderScopeTree(SCOPE_TREE, 0, activeModule)}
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
          <input type="checkbox" checked={document.body.dataset.theme === 'dark'} onChange={(e) => document.body.dataset.theme = e.target.checked ? 'dark' : 'light'} />
          Dark mode
        </label>
        <a className="q" href="#" style={{ marginTop: '6px', display: 'block' }}>
          <span>Screen Index</span>
          <b>F1</b>
        </a>
      </div>
    </aside>
  )
}

function renderScopeTree(nodes: any[], level: number, activeModule: string) {
  return nodes.map((node) => (
    <div key={node.name} className={`lvl${level} ${activeModule === node.name ? 'on' : ''}`}>
      {node.name}
      {node.children && renderScopeTree(node.children, level + 1, activeModule)}
    </div>
  ))
}