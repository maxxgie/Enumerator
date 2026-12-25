import React, { useState, useEffect } from 'react'

interface ReportItem {
  id: string
  title: string
  severity?: string
  addedAt: number
}

const STORAGE_KEY = 'report.builder.items'

function loadItems(): ReportItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed)) return parsed
    }
  } catch { /* ignore */ }
  return []
}

function saveItems(items: ReportItem[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(items)) } catch { /* ignore */ }
}

export function ReportBuilder() {
  const [items, setItems] = useState<ReportItem[]>(() => loadItems())
  const [dragOver, setDragOver] = useState(false)

  useEffect(() => {
    saveItems(items)
  }, [items])

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault()
    e.dataTransfer.dropEffect = 'copy'
    setDragOver(true)
  }

  const handleDragLeave = () => {
    setDragOver(false)
  }

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    setDragOver(false)
    try {
      const raw = e.dataTransfer.getData('application/json')
      if (raw) {
        const data = JSON.parse(raw)
        const id = String(data.id ?? data.rowId ?? Math.random())
        const title = String(data.title ?? data.name ?? data.value ?? 'Finding')
        const severity = data.severity ? String(data.severity) : undefined
        if (items.some((it) => it.id === id)) return
        setItems((prev) => [...prev, { id, title, severity, addedAt: Date.now() }])
      }
    } catch { /* ignore invalid drops */ }
  }

  const handleRemove = (id: string) => {
    setItems((prev) => prev.filter((it) => it.id !== id))
  }

  const handleClear = () => {
    setItems([])
  }

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(items, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'report-items.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div
      style={{
        position: 'fixed',
        bottom: 20,
        right: 20,
        width: 320,
        maxHeight: '60vh',
        overflow: 'auto',
        zIndex: 9998,
        boxShadow: '0 4px 16px rgba(0,0,0,0.4)',
      }}
    >
      <div
        onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      style={{
        border: dragOver ? '2px dashed var(--burp, #ff6633)' : '1px solid var(--line, #ccc)',
        borderRadius: 6,
        padding: 12,
        minHeight: 120,
        background: dragOver ? 'var(--burp-tint, rgba(255,102,51,0.08))' : 'var(--panel, #fff)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <strong style={{ fontSize: 13 }}>Report Builder</strong>
        <div style={{ display: 'flex', gap: 6 }}>
          <button type="button" onClick={handleExport} style={{ fontSize: 11, padding: '2px 8px' }}>Export</button>
          <button type="button" onClick={handleClear} style={{ fontSize: 11, padding: '2px 8px' }}>Clear</button>
        </div>
      </div>
      {items.length === 0 && (
        <div style={{ color: 'var(--muted)', fontSize: 12, textAlign: 'center', padding: 16 }}>
          Drag findings here to build a report
        </div>
      )}
      {items.map((item) => (
        <div
          key={item.id}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '6px 8px',
            marginBottom: 4,
            background: 'var(--bar, #f5f5f5)',
            borderRadius: 4,
            fontSize: 12,
          }}
        >
          <span>
            {item.severity && <span className={'sev-bar ' + item.severity.toLowerCase()} style={{ marginRight: 6, fontSize: 10 }}>{item.severity}</span>}
            {item.title}
          </span>
          <button type="button" onClick={() => handleRemove(item.id)} style={{ background: 'transparent', border: 'none', cursor: 'pointer', fontSize: 14, color: 'var(--muted)' }}>×</button>
        </div>
      ))}
      {items.length > 0 && (
        <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 4 }}>
          {items.length} item{items.length !== 1 ? 's' : ''} in report
        </div>
      )}
      </div>
    </div>
  )
}