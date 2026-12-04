interface TitleBarProps {
  mainTabLabel: string
  moduleLabel: string
  version: string
  dbName: string
  userName: string
  userRole: string
}

export function TitleBar({
  mainTabLabel,
  moduleLabel,
  version,
  dbName,
  userName,
  userRole
}: TitleBarProps) {
  return (
    <div className="titlebar" role="banner">
      <div className="glyph" aria-hidden="true">TS</div>
      <div className="name">Takeover Scanner</div>
      <div className="proj">
        {mainTabLabel} › {moduleLabel} · {version}
      </div>
      <div className="meta">
        local · {dbName} · {userName} ({userRole})
      </div>
      <div className="wbtns" role="group" aria-label="Window controls">
        <span title="Minimise">−</span>
        <span title="Maximise">□</span>
        <span className="close" title="Close">×</span>
      </div>
    </div>
  )
}