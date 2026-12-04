import React from 'react'

interface PageHeaderProps {
  title: string
  description?: string
  meta?: React.ReactNode
}

export function PageHeader({ title, description, meta }: PageHeaderProps) {
  return (
    <div className="pagehead">
      <div>
        <h1>{title}</h1>
        {description && <div className="desc">{description}</div>}
      </div>
      <div className="meta">
        {meta}
      </div>
    </div>
  )
}