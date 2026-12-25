import React, { useState, useEffect, useMemo, useRef } from 'react'
import { Column } from '../data/navigation'

interface BatchAction {
  label: string
  onClick: (rows: Array<Record<string, unknown>>) => void
  variant?: 'danger' | 'default' | 'primary'
}

interface DataTableProps {
  columns: Column[]
  data: Array<Record<string, unknown>>
  loading?: boolean
  onRowClick?: (row: Record<string, unknown>) => void
  emptyText?: string
  selectable?: boolean
  batchActions?: BatchAction[]
  getRowId?: (row: Record<string, unknown>, index: number) => string
  storageKey?: string
  sortable?: boolean
  resizable?: boolean
  draggable?: boolean
  copyAsCurl?: boolean
  groupBy?: string
  hoverPreview?: boolean
  resetKey?: number
}

interface PersistedState {
  sortColumn: string | null
  sortDirection: 'asc' | 'desc'
  columnWidths: Record<string, number>
}

function loadPersisted(key: string): PersistedState {
  try {
    const raw = localStorage.getItem(key)
    if (raw) {
      const parsed = JSON.parse(raw)
      return {
        sortColumn: parsed?.sortColumn ?? null,
        sortDirection: parsed?.sortDirection === 'desc' ? 'desc' : 'asc',
        columnWidths: (parsed?.columnWidths && typeof parsed.columnWidths === 'object') ? parsed.columnWidths : {},
      }
    }
  } catch { /* ignore */ }
  return { sortColumn: null, sortDirection: 'asc', columnWidths: {} }
}

export function DataTable({
  columns,
  data,
  loading,
  onRowClick,
  emptyText,
  selectable = true,
  batchActions,
  getRowId,
  storageKey,
  sortable = true,
  resizable = true,
  draggable = false,
  copyAsCurl = false,
  groupBy = undefined,
  hoverPreview = false,
  resetKey = 0,
}: DataTableProps) {
  const key = storageKey || `datatable.${typeof window !== 'undefined' ? window.location.pathname : 'default'}`
  const [persisted, setPersisted] = useState<PersistedState>(() => loadPersisted(key))
  const [selectedRow, setSelectedRow] = useState<number | null>(null)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [resizing, setResizing] = useState<{ col: string; startX: number; startW: number } | null>(null)
  const [hoveredRow, setHoveredRow] = useState<number | null>(null)
  const [hoverPos, setHoverPos] = useState<{ x: number; y: number } | null>(null)
  const hoveredRowRef = useRef<HTMLElement | null>(null)
  const observerRef = useRef<IntersectionObserver | null>(null)
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set())

  const rows = Array.isArray(data) ? data : []

  const rowId = (row: Record<string, unknown>, idx: number) =>
    getRowId ? getRowId(row, idx) : (row.id != null ? String(row.id) : String(idx))

  useEffect(() => {
    try { localStorage.setItem(key, JSON.stringify(persisted)) } catch { /* ignore */ }
  }, [key, persisted])

  // Re-read persisted state when resetKey changes (e.g. restored saved filter)
  useEffect(() => {
    if (resetKey === 0) return
    const loaded = loadPersisted(key)
    setPersisted(loaded)
  }, [resetKey])  // eslint-disable-line react-hooks/exhaustive-deps

  // Set up IntersectionObserver to hide tooltip when hovered row scrolls out of view
  useEffect(() => {
    if (!hoverPreview) return
    observerRef.current = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (!entry.isIntersecting) {
            setHoveredRow(null)
            setHoverPos(null)
            hoveredRowRef.current = null
          }
        }
      },
      { threshold: 0 }
    )
    return () => {
      observerRef.current?.disconnect()
      observerRef.current = null
    }
  }, [hoverPreview])

  useEffect(() => {
    if (!resizing) return
    const onMove = (e: MouseEvent) => {
      const delta = e.clientX - resizing.startX
      const newW = Math.max(40, resizing.startW + delta)
      setPersisted((p) => ({
        ...p,
        columnWidths: { ...p.columnWidths, [resizing.col]: newW },
      }))
    }
    const onUp = () => setResizing(null)
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
    document.body.style.cursor = 'col-resize'
    document.body.style.userSelect = 'none'
    return () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
  }, [resizing])

  const sortedRows = React.useMemo(() => {
    if (!persisted.sortColumn) return rows
    const col = persisted.sortColumn
    const dir = persisted.sortDirection
    return [...rows].sort((a, b) => {
      const av = a[col]
      const bv = b[col]
      let cmp = 0
      if (av == null && bv == null) cmp = 0
      else if (av == null) cmp = 1
      else if (bv == null) cmp = -1
      else if (typeof av === 'number' && typeof bv === 'number') cmp = av - bv
      else cmp = String(av).localeCompare(String(bv))
      return dir === 'desc' ? -cmp : cmp
    })
  }, [rows, persisted.sortColumn, persisted.sortDirection])

  // When groupBy is set, group rows by that field with collapsible headers
  const groupedRows = useMemo(() => {
    if (!groupBy) return null
    const groups = new Map<string, Array<Record<string, unknown>>>()
    for (const row of sortedRows) {
      const val = String(row[groupBy] ?? '(none)')
      if (!groups.has(val)) groups.set(val, [])
      groups.get(val)!.push(row)
    }
    return Array.from(groups.entries()).sort((a, b) => a[0].localeCompare(b[0]))
  }, [sortedRows, groupBy])

  const displayRows = groupedRows
    ? groupedRows.flatMap(([key, rows]) => collapsedGroups.has(key) ? [] : rows)
    : sortedRows

  const toggleGroup = (key: string) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }
  if (loading) {
    return (
      <div className="table-wrap" style={{ minHeight: '100px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100px', color: 'var(--muted)' }}>
          Loading...
        </div>
      </div>
    )
  }

  if (rows.length === 0) {
    return (
      <div className="table-wrap" style={{ minHeight: '100px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100px', color: 'var(--muted)' }}>
          {emptyText || 'No data available'}
        </div>
      </div>
    )
  }

  const allSelected = displayRows.length > 0 && displayRows.every((r, i) => selectedIds.has(rowId(r, i)))
  const someSelected = selectedIds.size > 0

  const toggleAll = () => {
    if (allSelected) setSelectedIds(new Set())
    else setSelectedIds(new Set(sortedRows.map((r, i) => rowId(r, i))))
  }

  const toggleRow = (row: Record<string, unknown>, idx: number) => {
    const id = rowId(row, idx)
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const handleSort = (colKey: string) => {
    if (!sortable) return
    setPersisted((p) => {
      if (p.sortColumn === colKey) {
        return { ...p, sortDirection: p.sortDirection === 'asc' ? 'desc' : 'asc' }
      }
      return { ...p, sortColumn: colKey, sortDirection: 'asc' }
    })
  }

  const selectedRows = displayRows.filter((r, i) => selectedIds.has(rowId(r, i)))

  const downloadBlob = (content: string, type: string, filename: string) => {
    const blob = new Blob([content], { type })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  }

  const exportJsonAction: BatchAction = {
    label: 'Export JSON',
    onClick: (rs) => {
      downloadBlob(JSON.stringify(rs, null, 2), 'application/json', 'export.json')
    },
  }

  const exportCsvAction: BatchAction = {
    label: 'Export CSV',
    onClick: (rs) => {
      if (!rs.length) return
      const keys = Object.keys(rs[0])
      const header = keys.join(',')
      const rows = rs.map((r) => keys.map((k) => {
        const v = r[k]
        const str = v == null ? '' : String(v)
        // Escape commas, quotes, newlines
        if (str.includes(',') || str.includes('"') || str.includes('\n')) {
          return '"' + str.replace(/"/g, '""') + '"'
        }
        return str
      }).join(','))
      downloadBlob([header, ...rows].join('\n'), 'text/csv', 'export.csv')
    },
  }

  const exportSarifAction: BatchAction = {
    label: 'Export SARIF',
    onClick: (rs) => {
      const results = rs.map((r) => ({
        ruleId: String(r.rule_id || r.check || r.title || 'finding'),
        level: String(r.severity || 'note').toLowerCase() === 'critical' || String(r.severity || '').toLowerCase() === 'high' ? 'error' : String(r.severity || '').toLowerCase() === 'medium' ? 'warning' : 'note',
        message: { text: String(r.description || r.title || r.message || '') },
        locations: r.url || r.target || r.location ? [{
          physicalLocation: {
            artifactLocation: { uri: String(r.url || r.target || r.location || '') },
          },
        }] : [],
      }))
      const sarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Enumerator', version: '1.0' } },
          results,
        }],
      }
      downloadBlob(JSON.stringify(sarif, null, 2), 'application/sarif+json', 'export.sarif')
    },
  }

  const defaultActions: BatchAction[] = batchActions
    ? [exportJsonAction, exportCsvAction, exportSarifAction, ...batchActions]
    : [exportJsonAction, exportCsvAction, exportSarifAction]

  if (copyAsCurl) {
    const curlAction: BatchAction = {
      label: 'Copy as cURL',
      onClick: (rs) => {
        const curls = rs.map((r) => {
          const method = String(r.method || r.http_method || 'GET').toUpperCase()
          const url = String(r.url || r.target_url || r.endpoint || r.path || '')
          const headers: Record<string, string> = {}
          if (r.headers && typeof r.headers === 'object') {
            Object.assign(headers, r.headers as Record<string, string>)
          }
          const body = r.body || r.request_body || r.payload
          let cmd = `curl -X ${method} '${url}'`
          for (const [k, v] of Object.entries(headers)) {
            cmd += ` -H '${k}: ${v}'`
          }
          if (body) {
            cmd += ` -d '${typeof body === 'string' ? body : JSON.stringify(body)}'`
          }
          return cmd
        })
        const text = curls.join('\n')
        navigator.clipboard.writeText(text).catch(() => {})
      },
    }
    defaultActions.unshift(curlAction)
  }

  const actions = defaultActions

  const getWidth = (colKey: string) => persisted.columnWidths[colKey]

  return (
    <div className="table-wrap" style={{ position: 'relative' }}>
      <table>
        <thead>
          <tr>
            {selectable && <th style={{ width: 32 }}><input type="checkbox" checked={allSelected} ref={(el) => { if (el) el.indeterminate = someSelected && !allSelected }} onChange={toggleAll} aria-label="Select all rows" /></th>}
            {columns.map((col) => (
              <th key={col.key} style={{ width: getWidth(col.key), position: 'relative', cursor: sortable ? 'pointer' : 'default', userSelect: 'none' }} onClick={() => handleSort(col.key)}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  {col.label}
                  {sortable && persisted.sortColumn === col.key && (
                    <span style={{ fontSize: '10px' }}>{persisted.sortDirection === 'asc' ? '▲' : '▼'}</span>
                  )}
                </span>
                {resizable && (
                  <span
                    onMouseDown={(e) => {
                      e.stopPropagation()
                      e.preventDefault()
                      const th = (e.currentTarget as HTMLElement).parentElement
                      const w = th ? th.getBoundingClientRect().width : 100
                      setResizing({ col: col.key, startX: e.clientX, startW: w })
                    }}
                    style={{ position: 'absolute', right: 0, top: 0, bottom: 0, width: 6, cursor: 'col-resize', background: 'transparent' }}
                  />
                )}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {groupedRows ? (
            groupedRows.map(([groupKey, groupRows]) => {
              const isCollapsed = collapsedGroups.has(groupKey)
              return (
                <React.Fragment key={groupKey}>
                  <tr
                    onClick={() => toggleGroup(groupKey)}
                    style={{ cursor: 'pointer', background: 'var(--row-head, #f0f0f0)', fontWeight: 600 }}
                  >
                    {selectable && <td />}
                    <td colSpan={columns.length} style={{ padding: '6px 8px' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 12 }}>{isCollapsed ? '▶' : '▼'}</span>
                        <span>{groupBy}: {groupKey}</span>
                        <span style={{ color: 'var(--muted)', fontWeight: 400, fontSize: 11 }}>({groupRows.length} rows)</span>
                      </span>
                    </td>
                  </tr>
                  {!isCollapsed && groupRows.map((row, rowIndex) => {
                    const globalIdx = sortedRows.indexOf(row)
                    const id = rowId(row, globalIdx >= 0 ? globalIdx : rowIndex)
                    const isSelected = selectedIds.has(id)
                    return (
                      <tr key={id} draggable={draggable} onDragStart={draggable ? (e) => {
                        e.dataTransfer.setData('application/json', JSON.stringify(row))
                        e.dataTransfer.effectAllowed = 'copy'
                        const ghost = document.createElement('div')
                        ghost.textContent = String(row.title || row.name || row.id || 'Finding')
                        ghost.style.cssText = 'position:fixed;top:-1000px;left:-1000px;padding:4px 8px;background:var(--burp,#ff6633);color:#fff;border-radius:4px;font-size:12px;pointer-events:none;'
                        document.body.appendChild(ghost)
                        e.dataTransfer.setDragImage(ghost, 0, 0)
                        setTimeout(() => document.body.removeChild(ghost), 0)
                      } : undefined} className={(selectedRow === globalIdx ? 'selected ' : '') + (row.severity ? 'sev-row-' + String(row.severity).toLowerCase() : '')} onClick={() => { setSelectedRow(globalIdx); onRowClick?.(row) }} onMouseEnter={(e) => { if (hoverPreview) { setHoveredRow(globalIdx); setHoverPos({ x: e.clientX, y: e.clientY }); const el = e.currentTarget as HTMLElement; hoveredRowRef.current = el; observerRef.current?.observe(el) } }} onMouseMove={(e) => { if (hoverPreview && hoveredRow === globalIdx) { setHoverPos({ x: e.clientX, y: e.clientY }) } }} onMouseLeave={() => { if (hoverPreview) { if (hoveredRowRef.current) observerRef.current?.unobserve(hoveredRowRef.current); hoveredRowRef.current = null; setHoveredRow(null); setHoverPos(null) } }} style={isSelected ? { background: 'var(--burp-tint, rgba(255,102,51,0.12))' } : undefined}>
                        {selectable && (
                          <td onClick={(e) => e.stopPropagation()}>
                            <input type="checkbox" checked={isSelected} onChange={() => toggleRow(row, globalIdx >= 0 ? globalIdx : rowIndex)} aria-label={`Select row ${rowIndex + 1}`} />
                          </td>
                        )}
                        {columns.map((col) => (
                          <td key={col.key} style={{ width: getWidth(col.key) }}>
                            {renderCell(row[col.key], col.key)}
                          </td>
                        ))}
                      </tr>
                    )
                  })}
                </React.Fragment>
              )
            })
          ) : (
            displayRows.map((row, rowIndex) => {
              const id = rowId(row, rowIndex)
              const isSelected = selectedIds.has(id)
              return (
                <tr key={id} draggable={draggable} onDragStart={draggable ? (e) => {
                  e.dataTransfer.setData('application/json', JSON.stringify(row))
                  e.dataTransfer.effectAllowed = 'copy'
                  // Ghost preview
                  const ghost = document.createElement('div')
                  ghost.textContent = String(row.title || row.name || row.id || 'Finding')
                  ghost.style.cssText = 'position:fixed;top:-1000px;left:-1000px;padding:4px 8px;background:var(--burp,#ff6633);color:#fff;border-radius:4px;font-size:12px;pointer-events:none;'
                  document.body.appendChild(ghost)
                  e.dataTransfer.setDragImage(ghost, 0, 0)
                  setTimeout(() => document.body.removeChild(ghost), 0)
                } : undefined} className={(selectedRow === rowIndex ? 'selected ' : '') + (row.severity ? 'sev-row-' + String(row.severity).toLowerCase() : '')} onClick={() => { setSelectedRow(rowIndex); onRowClick?.(row) }} onMouseEnter={(e) => { if (hoverPreview) { setHoveredRow(rowIndex); setHoverPos({ x: e.clientX, y: e.clientY }); const el = e.currentTarget as HTMLElement; hoveredRowRef.current = el; observerRef.current?.observe(el) } }} onMouseMove={(e) => { if (hoverPreview && hoveredRow === rowIndex) { setHoverPos({ x: e.clientX, y: e.clientY }) } }} onMouseLeave={() => { if (hoverPreview) { if (hoveredRowRef.current) observerRef.current?.unobserve(hoveredRowRef.current); hoveredRowRef.current = null; setHoveredRow(null); setHoverPos(null) } }} style={isSelected ? { background: 'var(--burp-tint, rgba(255,102,51,0.12))' } : undefined}>
                  {selectable && (
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={isSelected} onChange={() => toggleRow(row, rowIndex)} aria-label={`Select row ${rowIndex + 1}`} />
                    </td>
                  )}
                  {columns.map((col) => (
                    <td key={col.key} style={{ width: getWidth(col.key) }}>
                      {renderCell(row[col.key], col.key)}
                    </td>
                  ))}
                </tr>
              )
            })
          )}
        </tbody>
      </table>

      {hoverPreview && hoveredRow !== null && hoverPos && displayRows[hoveredRow] && (
        <div
          style={{
            position: 'fixed',
            left: hoverPos.x + 12,
            top: hoverPos.y + 12,
            background: 'var(--panel, #fff)',
            border: '1px solid var(--line, #ccc)',
            borderRadius: 6,
            boxShadow: '0 4px 12px rgba(0,0,0,0.2)',
            padding: 10,
            maxWidth: 360,
            maxHeight: 200,
            overflow: 'auto',
            zIndex: 10000,
            fontSize: 11,
          }}
        >
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Preview</div>
          <div style={{ wordBreak: 'break-word', color: 'var(--muted)' }}>
            {String(displayRows[hoveredRow].evidence || displayRows[hoveredRow].snippet || displayRows[hoveredRow].description || displayRows[hoveredRow].title || '(no preview)')}
          </div>
        </div>
      )}

      {selectable && someSelected && (
        <div style={{ position: 'fixed', bottom: 40, left: '50%', transform: 'translateX(-50%)', background: 'var(--chrome, #333)', color: '#fff', padding: '8px 16px', borderRadius: 6, boxShadow: '0 4px 12px rgba(0,0,0,0.3)', display: 'flex', alignItems: 'center', gap: 12, zIndex: 999, fontSize: 13 }}>
          <span><b>{selectedIds.size}</b> selected</span>
          {actions.map((a, i) => (
            <button key={i} type="button" onClick={() => { a.onClick(selectedRows); setSelectedIds(new Set()) }} style={{ padding: '4px 10px', border: '1px solid rgba(255,255,255,0.3)', borderRadius: 4, background: a.variant === 'danger' ? 'rgba(248,81,73,0.8)' : a.variant === 'primary' ? 'rgba(46,160,67,0.8)' : 'rgba(255,255,255,0.15)', color: '#fff', cursor: 'pointer', fontSize: 12 }}>
              {a.label}
            </button>
          ))}
          <button type="button" onClick={() => setSelectedIds(new Set())} style={{ padding: '4px 8px', border: 'none', background: 'transparent', color: '#fff', cursor: 'pointer', fontSize: 12 }}>Clear</button>
        </div>
      )}
    </div>
  )
}

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info', 'informational'])

function renderCell(value: unknown, key: string) {
  if (value === null || value === undefined) return <span style={{ color: 'var(--muted)' }}>(empty)</span>
  if (React.isValidElement(value)) return value
  if (typeof value === 'object') return <code>{JSON.stringify(value)}</code>
  const str = String(value)
  if (key === 'severity' && SEVERITIES.has(str.toLowerCase())) {
    const sev = str.toLowerCase()
    return <span className={'sev-bar ' + sev}>{str}</span>
  }
  if (key.includes('sha256') || key.includes('hash') || key.includes('id')) {
    return <code>{str}</code>
  }
  return str
}
