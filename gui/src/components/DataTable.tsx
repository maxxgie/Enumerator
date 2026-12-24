import React from 'react'
import { Column } from '../data/navigation'

interface DataTableProps {
  columns: Column[]
  data: Array<Record<string, unknown>>
  loading?: boolean
  onRowClick?: (row: Record<string, unknown>) => void
  emptyText?: string
}

export function DataTable({ columns, data, loading, onRowClick, emptyText }: DataTableProps) {
  const [selectedRow, setSelectedRow] = React.useState<number | null>(null)
  const rows = Array.isArray(data) ? data : []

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

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key}>{col.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, rowIndex) => (
            <tr
              key={row.id != null ? String(row.id) : rowIndex}
              className={selectedRow === rowIndex ? 'selected' : ''}
              onClick={() => { setSelectedRow(rowIndex); onRowClick?.(row) }}
            >
              {columns.map((col) => (
                <td key={col.key}>
                  {renderCell(row[col.key], col.key)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function renderCell(value: unknown, key: string) {
  if (value === null || value === undefined) return <span style={{ color: 'var(--muted)' }}>(empty)</span>
  if (React.isValidElement(value)) return value
  if (typeof value === 'object') return <code>{JSON.stringify(value)}</code>
  if (key.includes('sha256') || key.includes('hash') || key.includes('id')) {
    return <code>{String(value)}</code>
  }
  return String(value)
}