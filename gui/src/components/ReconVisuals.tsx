import { useMemo, useState } from 'react'
import type { ReconGraphEdge, ReconGraphNode, ReconItem } from './reconWorkspaceModel'
import { formatCount, formatTime, itemAlive, itemCloud, itemTechnologies } from './reconWorkspaceModel'

export interface ChartDatum {
  label: string
  value: number
  color?: string
}

const PALETTE = ['#4a9eff', '#2ecc71', '#f0ad4e', '#e67e22', '#9b59b6', '#1abc9c', '#e84393', '#f1c40f', '#5bc0de', '#ff7f50']

export function typeColor(label: string): string {
  let hash = 0
  for (let i = 0; i < label.length; i++) hash = (hash * 31 + label.charCodeAt(i)) >>> 0
  return PALETTE[hash % PALETTE.length]
}

export function DistributionBars({
  data, onSelect, empty = 'No data yet.', limit = 12,
}: {
  data: ChartDatum[]
  onSelect?: (label: string) => void
  empty?: string
  limit?: number
}) {
  const rows = data.filter(d => d.value > 0).slice(0, limit)
  const max = Math.max(1, ...rows.map(r => r.value))
  if (!rows.length) return <div className="recon-empty">{empty}</div>
  return (
    <div className="recon-bars">
      {rows.map((row, i) => {
        const pct = Math.max(2, Math.round((row.value / max) * 100))
        const color = row.color || typeColor(row.label)
        return (
          <button
            key={`${row.label}-${i}`}
            type="button"
            className="recon-bar-row"
            onClick={() => onSelect?.(row.label)}
            title={`${row.label}: ${formatCount(row.value)}${onSelect ? ' (click to filter)' : ''}`}
          >
            <span className="recon-bar-label">{row.label}</span>
            <span className="recon-bar-track"><span className="recon-bar-fill" style={{ width: `${pct}%`, background: color }} /></span>
            <span className="recon-bar-value">{formatCount(row.value)}</span>
          </button>
        )
      })}
    </div>
  )
}

export function DonutChart({
  data, onSelect, centerLabel, centerValue,
}: {
  data: ChartDatum[]
  onSelect?: (label: string) => void
  centerLabel: string
  centerValue: string
}) {
  const rows = data.filter(d => d.value > 0).slice(0, 10)
  const total = rows.reduce((sum, r) => sum + r.value, 0)
  const r = 54
  const c = 2 * Math.PI * r
  let offset = 0
  if (!rows.length) {
    return (
      <div className="recon-donut-wrap">
        <svg viewBox="0 0 140 140" className="recon-donut" aria-label="Empty distribution">
          <circle cx="70" cy="70" r={r} fill="none" stroke="var(--line-soft)" strokeWidth="18" />
          <text x="70" y="68" textAnchor="middle" className="recon-donut-center">{centerValue}</text>
          <text x="70" y="84" textAnchor="middle" className="recon-donut-sub">{centerLabel}</text>
        </svg>
      </div>
    )
  }
  return (
    <div className="recon-donut-wrap">
      <svg viewBox="0 0 140 140" className="recon-donut" aria-label="Distribution chart">
        <circle cx="70" cy="70" r={r} fill="none" stroke="var(--line-soft)" strokeWidth="18" />
        {rows.map((row, i) => {
          const len = (row.value / total) * c
          const dash = `${len} ${c - len}`
          const seg = (
            <circle
              key={`${row.label}-${i}`}
              cx="70" cy="70" r={r} fill="none"
              stroke={row.color || typeColor(row.label)}
              strokeWidth="18"
              strokeDasharray={dash}
              strokeDashoffset={-offset}
              transform="rotate(-90 70 70)"
              style={{ cursor: onSelect ? 'pointer' : 'default', transition: 'stroke-width .15s' }}
              onClick={() => onSelect?.(row.label)}
            >
              <title>{`${row.label}: ${formatCount(row.value)} (${Math.round((row.value / total) * 100)}%)`}</title>
            </circle>
          )
          offset += len
          return seg
        })}
        <text x="70" y="68" textAnchor="middle" className="recon-donut-center">{centerValue}</text>
        <text x="70" y="84" textAnchor="middle" className="recon-donut-sub">{centerLabel}</text>
      </svg>
      <div className="recon-donut-legend">
        {rows.map((row, i) => (
          <button key={`${row.label}-${i}`} type="button" className="recon-legend-item" onClick={() => onSelect?.(row.label)}>
            <i style={{ background: row.color || typeColor(row.label) }} />
            <span>{row.label}</span>
            <b>{formatCount(row.value)}</b>
          </button>
        ))}
      </div>
    </div>
  )
}

export function GrowthChart({ points }: { points: Array<{ label: string; value: number }> }) {
  const rows = points.slice(-18)
  const max = Math.max(1, ...rows.map(r => r.value))
  if (!rows.length) return <div className="recon-empty">No discovery timeline yet.</div>
  const w = 520
  const h = 120
  const gap = 4
  const barW = Math.max(6, (w - rows.length * gap) / rows.length)
  return (
    <div className="recon-growth">
      <svg viewBox={`0 0 ${w} ${h + 22}`} role="img" aria-label="Discovery growth chart">
        <line x1="0" y1={h} x2={w} y2={h} stroke="var(--line)" strokeWidth="1" />
        {rows.map((row, i) => {
          const bh = Math.max(2, (row.value / max) * (h - 14))
          const x = i * (barW + gap)
          return (
            <g key={`${row.label}-${i}`}>
              <rect x={x} y={h - bh} width={barW} height={bh} rx="2" fill="var(--burp)" opacity="0.85">
                <title>{`${row.label}: ${formatCount(row.value)}`}</title>
              </rect>
              {i % 2 === 0 || rows.length <= 10 ? (
                <text x={x + barW / 2} y={h + 14} textAnchor="middle" fontSize="8" fill="var(--muted)">{row.label}</text>
              ) : null}
            </g>
          )
        })}
      </svg>
    </div>
  )
}

export function Heatmap({
  rows, cols, counts, onSelect,
}: {
  rows: string[]
  cols: string[]
  counts: Record<string, number>
  onSelect?: (row: string, col: string) => void
}) {
  const max = Math.max(1, ...Object.values(counts))
  if (!rows.length || !cols.length) return <div className="recon-empty">No discovery source/type matrix yet.</div>
  const rowList = rows.slice(0, 14)
  const colList = cols.slice(0, 10)
  return (
    <div className="recon-heatmap-wrap">
      <table className="recon-heatmap">
        <thead>
          <tr>
            <th>Type / Source</th>
            {colList.map(c => <th key={c} title={c}>{c.length > 16 ? `${c.slice(0, 15)}…` : c}</th>)}
          </tr>
        </thead>
        <tbody>
          {rowList.map(r => (
            <tr key={r}>
              <th title={r}>{r}</th>
              {colList.map(c => {
                const v = counts[`${r}::${c}`] || 0
                const alpha = v ? 0.18 + (v / max) * 0.72 : 0
                return (
                  <td key={c}>
                    <button
                      type="button"
                      className="recon-heat-cell"
                      style={{ background: v ? `rgba(255, 102, 51, ${alpha})` : 'transparent' }}
                      title={`${r} × ${c}: ${formatCount(v)}${onSelect ? ' (click to filter)' : ''}`}
                      onClick={() => onSelect?.(r, c)}
                    >{v ? formatCount(v) : ''}</button>
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function RelationshipGraph({
  nodes, edges, selected, onSelect, height = 340, compact = false,
}: {
  nodes: ReconGraphNode[]
  edges: ReconGraphEdge[]
  selected: string
  onSelect: (value: string) => void
  height?: number
  compact?: boolean
}) {
  const [hover, setHover] = useState('')
  const layout = useMemo(() => {
    const byId = new Map(nodes.map(n => [n.id, n]))
    const degree = new Map<string, number>()
    for (const e of edges) {
      const a = e.src_id || `:${e.source.toLowerCase()}`
      const b = e.dst_id || `:${e.target.toLowerCase()}`
      degree.set(a, (degree.get(a) || 0) + 1)
      degree.set(b, (degree.get(b) || 0) + 1)
    }
    const selLow = selected.toLowerCase()
    const focusNode = nodes.find(n => n.value.toLowerCase() === selLow)
      || [...nodes].sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0))[0]
    const focusId = focusNode?.id || ''
    const neighbors = new Set<string>()
    for (const e of edges) {
      const a = byId.get(e.src_id || '')
      const b = byId.get(e.dst_id || '')
      if (!a || !b) continue
      if (a.id === focusId) neighbors.add(b.id)
      if (b.id === focusId) neighbors.add(a.id)
    }
    const nodeIds = nodes.slice(0, compact ? 22 : 44)
    const width = 660
    const h = compact ? 220 : Math.max(280, height)
    const cx = width / 2
    const cy = h / 2
    const pos = new Map<string, { x: number; y: number }>()
    if (focusNode) pos.set(focusNode.id, { x: cx, y: cy })
    const neigh = nodeIds.filter(n => n.id !== focusId && neighbors.has(n.id)).slice(0, compact ? 10 : 16)
    const rest = nodeIds.filter(n => n.id !== focusId && !neighbors.has(n.id))
    neigh.forEach((n, i) => {
      const angle = (2 * Math.PI * i) / Math.max(1, neigh.length) - Math.PI / 2
      const radius = compact ? 76 : Math.min(170, 92 + neigh.length * 3)
      pos.set(n.id, { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) })
    })
    const ringCount = rest.length
    rest.forEach((n, i) => {
      const angle = (2 * Math.PI * i) / Math.max(1, ringCount) - Math.PI / 2
      const radius = (compact ? 104 : 250) + (i % 2) * 20
      pos.set(n.id, {
        x: Math.max(54, Math.min(width - 54, cx + Math.min(radius, width / 2 - 58) * Math.cos(angle))),
        y: Math.max(28, Math.min(h - 34, cy + radius * 0.82 * Math.sin(angle))),
      })
    })
    const byIdPos = new Map<string, { x: number; y: number }>()
    for (const n of nodeIds) {
      const p = pos.get(n.id)
      if (p) byIdPos.set(n.id, p)
    }
    const visibleEdges = edges.filter(e => {
      const a = e.src_id || ''
      const b = e.dst_id || ''
      return byIdPos.has(a) && byIdPos.has(b)
    }).slice(0, compact ? 35 : 90)
    return { width, height: h, pos: byIdPos, nodeIds, visibleEdges, focusId }
  }, [nodes, edges, selected, height, compact])

  if (!layout.nodeIds.length) {
    return <div className="recon-empty">No asset relationships yet. Run recon capabilities to build the graph.</div>
  }
  const active = hover || selected.toLowerCase()

  return (
    <div className="recon-graph-wrap">
      <svg viewBox={`0 0 ${layout.width} ${layout.height}`} className="recon-graph" role="img" aria-label="Asset relationship graph">
        {layout.visibleEdges.map((e, i) => {
          const a = layout.pos.get(e.src_id || '')
          const b = layout.pos.get(e.dst_id || '')
          if (!a || !b) return null
          const involves = active && (e.source.toLowerCase() === active || e.target.toLowerCase() === active)
          return (
            <g key={`${e.id}-${i}`}>
              <line
                x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                stroke={involves ? 'var(--burp)' : 'var(--line-soft)'}
                strokeWidth={involves ? 1.8 : 1}
                opacity={involves ? 0.95 : 0.55}
              />
              <title>{`${e.source} —[${e.relation}]→ ${e.target}`}</title>
            </g>
          )
        })}
        {layout.nodeIds.map(n => {
          const p = layout.pos.get(n.id)
          if (!p) return null
          const isFocus = n.id === layout.focusId
          const isActive = active && n.value.toLowerCase() === active
          const radius = isFocus ? 10 : isActive ? 8 : 5.5
          return (
            <g
              key={n.id}
              transform={`translate(${p.x}, ${p.y})`}
              style={{ cursor: 'pointer' }}
              onClick={() => onSelect(n.value)}
              onMouseEnter={() => setHover(n.value.toLowerCase())}
              onMouseLeave={() => setHover('')}
            >
              <circle r={radius + 3} fill="transparent" />
              <circle r={radius} fill={typeColor(n.type)} stroke={isFocus || isActive ? '#fff' : 'var(--panel)'} strokeWidth={isFocus || isActive ? 2 : 1} />
              {(!compact || isFocus || isActive) && (
                <text x={radius + 5} y="3" fontSize="8.5" fill="var(--text)" style={{ pointerEvents: 'none' }}>
                  {n.value.length > 34 ? `${n.value.slice(0, 32)}…` : n.value}
                </text>
              )}
              <title>{`${n.value} (${n.type})`}</title>
            </g>
          )
        })}
      </svg>
      {!compact && (
        <div className="recon-legend">
          {Array.from(new Set(layout.nodeIds.map(n => n.type))).slice(0, 10).map(t => (
            <span key={t}><i style={{ background: typeColor(t) }} />{t}</span>
          ))}
        </div>
      )}
    </div>
  )
}

export function AssetBadgeRow({ item }: { item: ReconItem }) {
  const md = item.metadata || {}
  const badges: Array<{ text: string; cls?: string }> = []
  const alive = itemAlive(item)
  if (alive !== 'unknown') badges.push({ text: alive, cls: alive === 'alive' ? 'ok' : 'failed' })
  const status = md.status_code ?? md.status
  if (status != null && status !== '' && typeof status !== 'boolean') badges.push({ text: typeof status === 'string' && !/^\d+$/.test(status) ? status : `HTTP ${status}` })
  if (md.record_type) badges.push({ text: String(md.record_type).toUpperCase() })
  const techs = itemTechnologies(item)
  if (techs.length) badges.push({ text: techs.slice(0, 2).join(', ') + (techs.length > 2 ? ` +${techs.length - 2}` : '') })
  const cloud = itemCloud(item)
  if (cloud) badges.push({ text: cloud })
  if (md.issuer) badges.push({ text: `issuer: ${String(md.issuer).slice(0, 40)}` })
  if (md.severity) badges.push({ text: String(md.severity).toUpperCase(), cls: String(md.severity).toLowerCase() === 'critical' || String(md.severity).toLowerCase() === 'high' ? 'failed' : 'medium' })
  if (md.historical) badges.push({ text: 'historical' })
  return (
    <span className="recon-badges">
      {badges.map((b, i) => <span key={`${b.text}-${i}`} className={`recon-badge ${b.cls || ''}`}>{b.text}</span>)}
    </span>
  )
}

export function TimelineList({
  entries,
}: {
  entries: Array<{ id: string | number; time: string; title: string; detail?: string; source?: string; kind?: string }>
}) {
  if (!entries.length) return <div className="recon-empty">No timeline events yet. Run a reconnaissance capability.</div>
  return (
    <div className="recon-timeline">
      {entries.slice(0, 300).map((e, i) => (
        <div className="recon-timeline-row" key={`${e.id}-${i}`}>
          <span className="recon-timeline-dot" />
          <div className="recon-timeline-time">{formatTime(e.time)}</div>
          <div className="recon-timeline-body">
            <div className="recon-timeline-title">{e.title}</div>
            {e.detail && <div className="recon-timeline-detail">{e.detail}</div>}
            <div className="recon-timeline-meta">
              {e.kind && <span className="recon-chip">{e.kind}</span>}
              {e.source && <span className="recon-chip">{e.source}</span>}
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}
