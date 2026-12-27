import { useEffect, useMemo, useState, type ReactNode } from 'react'
import type { ReconItem } from './reconWorkspaceModel'
import { formatCount, formatTime, itemConfidence } from './reconWorkspaceModel'
import { AssetBadgeRow } from './ReconVisuals'

export function CollapsibleSection({
  title, subtitle, count, defaultOpen = false, open: controlledOpen, onToggle, onOpen, actions, children, className = '', id, keepMounted = false,
}: {
  title: string
  subtitle?: string
  count?: number
  defaultOpen?: boolean
  open?: boolean
  onToggle?: (open: boolean) => void
  onOpen?: () => void
  actions?: ReactNode
  children: ReactNode
  className?: string
  id?: string
  keepMounted?: boolean
}) {
  const [innerOpen, setInnerOpen] = useState(defaultOpen)
  const open = controlledOpen != null ? controlledOpen : innerOpen
  const toggle = () => {
    const next = !open
    if (controlledOpen == null) setInnerOpen(next)
    onToggle?.(next)
    if (next) onOpen?.()
  }
  return (
    <section id={id} className={`recon-section ${open ? 'open' : ''} ${className}`}>
      <div
        className="recon-section-head"
        role="button"
        tabIndex={0}
        aria-expanded={open}
        onClick={toggle}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle() } }}
      >
        <span className="recon-chevron">{open ? '▾' : '▸'}</span>
        <span className="recon-section-heading">
          <span className="recon-section-title">{title}</span>
          {subtitle && <span className="recon-section-subtitle">{subtitle}</span>}
        </span>
        {count != null && <span className="recon-count">{formatCount(count)}</span>}
        {actions && <span className="recon-section-actions" onClick={e => e.stopPropagation()}>{actions}</span>}
      </div>
      {keepMounted
        ? <div className="recon-section-body" style={{ display: open ? undefined : 'none' }}>{children}</div>
        : open && <div className="recon-section-body">{children}</div>}
    </section>
  )
}

export function DetailsBlock({
  title, count, defaultOpen = false, onOpen, actions, children,
}: {
  title: string
  count?: number
  defaultOpen?: boolean
  onOpen?: () => void
  actions?: ReactNode
  children: ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  const toggle = () => {
    const next = !open
    setOpen(next)
    if (next) onOpen?.()
  }
  return (
    <div className={`recon-details-block ${open ? 'open' : ''}`}>
      <div
        className="recon-details-head"
        role="button"
        tabIndex={0}
        aria-expanded={open}
        onClick={toggle}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle() } }}
      >
        <span className="recon-chevron">{open ? '▾' : '▸'}</span>
        <span className="recon-details-title">{title}</span>
        {count != null && <span className="recon-count">{formatCount(count)}</span>}
        {actions && <span className="recon-section-actions" onClick={e => e.stopPropagation()}>{actions}</span>}
      </div>
      {open && <div className="recon-details-body">{children}</div>}
    </div>
  )
}

export function AssetList({
  items, selected, onSelect, onRunCapability, emptyText, actions,
}: {
  items: ReconItem[]
  selected: string
  onSelect: (item: ReconItem) => void
  onRunCapability?: (capId: string) => void
  emptyText?: string
  actions?: Array<{ id: string; label: string }>
}) {
  const [visible, setVisible] = useState(80)
  useEffect(() => { setVisible(80) }, [items])
  const rows = useMemo(() => items.slice(0, visible), [items, visible])
  if (!items.length) {
    return (
      <div className="recon-empty-block">
        <div className="recon-empty">{emptyText || 'No assets match the current search and filters.'}</div>
        {actions && actions.length > 0 && onRunCapability && (
          <div className="recon-chip-list" style={{ justifyContent: 'center' }}>
            {actions.map(a => (
              <button key={a.id} className="recon-btn" onClick={() => onRunCapability(a.id)}>Run {a.label}</button>
            ))}
          </div>
        )}
      </div>
    )
  }
  return (
    <div className="recon-asset-list">
      <div className="recon-table-wrap">
        <table className="recon-table">
          <thead>
            <tr>
              <th>Asset</th>
              <th>Type</th>
              <th>Signals</th>
              <th>Source / engine attribution</th>
              <th>Confidence</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((item, i) => {
              const isSel = selected && selected.toLowerCase() === item.value.toLowerCase()
              const summary = String(item.metadata?.summary || item.metadata?.title || item.metadata?.registrar || item.metadata?.provider || item.metadata?.issuer || '')
              return (
                <tr
                  key={`${item.type}:${item.value}:${i}`}
                  className={isSel ? 'selected' : ''}
                  onClick={() => onSelect(item)}
                >
                  <td>
                    <button
                      type="button"
                      className="recon-asset-link"
                      onClick={(e) => { e.stopPropagation(); onSelect(item) }}
                      title={item.value}
                    >
                      {item.value.length > 110 ? `${item.value.slice(0, 108)}…` : item.value}
                    </button>
                    {summary && <div className="recon-row-summary">{summary.length > 150 ? `${summary.slice(0, 148)}…` : summary}</div>}
                  </td>
                  <td><span className="recon-type-pill">{item.type}</span></td>
                  <td><AssetBadgeRow item={item} /></td>
                  <td>
                    <div className="recon-chip-list">
                      {item.sources.slice(0, 3).map(s => <span key={s} className="recon-chip">{s}</span>)}
                      {item.sources.length > 3 && <span className="recon-chip">+{item.sources.length - 3}</span>}
                    </div>
                    <div className="recon-row-method">
                      {String(item.metadata?.engine || item.metadata?.intel_kind || '')}
                    </div>
                  </td>
                  <td>{Math.round(itemConfidence(item) * 100)}%</td>
                  <td className="recon-muted recon-nowrap">{formatTime(item.last_seen)}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {items.length > visible && (
        <div className="recon-more-row">
          <span className="recon-muted">Showing {rows.length} of {formatCount(items.length)}. Rendering is incremental for large datasets.</span>
          <button className="recon-btn" onClick={() => setVisible(v => v + 160)}>Show more</button>
        </div>
      )}
    </div>
  )
}

export function ReconSection({
  title, subtitle, count, actions, children, className = '', id,
}: {
  title: string
  subtitle?: string
  count?: number
  actions?: ReactNode
  children: ReactNode
  className?: string
  id?: string
}) {
  return (
    <section id={id} className={`recon-section open ${className}`}>
      <div className="recon-section-head static">
        <span className="recon-section-heading">
          <span className="recon-section-title">{title}</span>
          {subtitle && <span className="recon-section-subtitle">{subtitle}</span>}
        </span>
        {count != null && <span className="recon-count">{formatCount(count)}</span>}
        {actions && <span className="recon-section-actions">{actions}</span>}
      </div>
      <div className="recon-section-body">{children}</div>
    </section>
  )
}
