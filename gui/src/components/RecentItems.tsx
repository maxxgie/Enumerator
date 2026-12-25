import { useState, useEffect } from 'react'

interface RecentItem {
  id: string
  label: string
  type: 'finding' | 'target' | 'asset'
  path: string
  viewedAt: number
}

const STORAGE_KEY = 'recent.items.v1'
const MAX_ITEMS = 10

function loadItems(): RecentItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed)) return parsed
    }
  } catch { /* ignore */ }
  return []
}

function saveItems(items: RecentItem[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(items)) } catch { /* ignore */ }
}

export function addRecentItem(item: Omit<RecentItem, 'viewedAt'>) {
  const items = loadItems()
  const filtered = items.filter((i) => i.id !== item.id)
  const next = [{ ...item, viewedAt: Date.now() }, ...filtered].slice(0, MAX_ITEMS)
  saveItems(next)
}

export function RecentItems() {
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState<RecentItem[]>(() => loadItems())

  useEffect(() => {
    const refresh = () => setItems(loadItems())
    window.addEventListener('recent-items-changed', refresh)
    const openHandler = () => { setItems(loadItems()); setOpen(true) }
    window.addEventListener('open-recent-items', openHandler)
    return () => {
      window.removeEventListener('recent-items-changed', refresh)
      window.removeEventListener('open-recent-items', openHandler)
    }
  }, [])

  const handleSelect = (item: RecentItem) => {
    setOpen(false)
    window.location.href = item.path
  }

  const handleClear = () => {
    saveItems([])
    setItems([])
  }

  const typeLabels: Record<string, string> = {
    finding: 'F',
    target: 'T',
    asset: 'A',
  }

  return (
    <div style={{ position: 'relative', display: 'inline-block' }}>
      <button
        type="button"
        onClick={() => { setOpen((o) => !o); setItems(loadItems()) }}
        style={{ fontSize: 11, padding: '2px 8px' }}
        title="Recent items"
      >
        Recent ▾
      </button>
      {open && (
        <div
          style={{
            position: 'absolute',
            top: '100%',
            right: 0,
            background: 'var(--panel, #fff)',
            border: '1px solid var(--line, #ccc)',
            borderRadius: 6,
            boxShadow: '0 4px 12px rgba(0,0,0,0.2)',
            minWidth: 220,
            maxHeight: 300,
            overflow: 'auto',
            zIndex: 10000,
            fontSize: 12,
          }}
        >
          {items.length === 0 && (
            <div style={{ padding: 12, color: 'var(--muted)', textAlign: 'center' }}>No recent items</div>
          )}
          {items.map((item) => (
            <div
              key={item.id}
              onClick={() => handleSelect(item)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                padding: '6px 10px',
                cursor: 'pointer',
                borderBottom: '1px solid var(--line-soft, #eee)',
              }}
              onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bar, #f5f5f5)')}
              onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
            >
              <span style={{ fontWeight: 700, fontSize: 10, color: 'var(--burp, #ff6633)', width: 16, textAlign: 'center' }}>
                {typeLabels[item.type] || '?'}
              </span>
              <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {item.label}
              </span>
            </div>
          ))}
          {items.length > 0 && (
            <div
              onClick={handleClear}
              style={{ padding: '4px 10px', textAlign: 'center', cursor: 'pointer', color: 'var(--muted)', fontSize: 11 }}
            >
              Clear all
            </div>
          )}
        </div>
      )}
    </div>
  )
}