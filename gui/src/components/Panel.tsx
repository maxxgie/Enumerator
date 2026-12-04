interface PanelProps {
  title: string
  subtitle?: string
  children: React.ReactNode
  className?: string
}

export function Panel({ title, subtitle, children, className = '' }: PanelProps) {
  return (
    <div className={`panel ${className}`}>
      <div className="panel-h">
        <span>{title}</span>
        {subtitle && <span className="tag">{subtitle}</span>}
      </div>
      <div className="panel-b">
        {children}
      </div>
    </div>
  )
}