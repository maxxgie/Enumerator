import { useState, useEffect } from 'react'

interface Bookmark {
  name: string
  url: string
  filters: Record<string, string>
  createdAt: number
}

const STORAGE_KEY = 'enumerator.bookmarks.v1'

function loadBookmarks(): Bookmark[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed)) return parsed
    }
  } catch { /* ignore */ }
  return []
}

function saveBookmarks(books: Bookmark[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(books)) } catch { /* ignore */ }
}

interface Props {
  open: boolean
  onClose: () => void
  navigate?: (path: string) => void
  moduleId?: string
}

export function BookmarksDialog({ open, onClose, navigate, moduleId }: Props) {
  const [bookmarks, setBookmarks] = useState<Bookmark[]>(() => loadBookmarks())
  const [name, setName] = useState('')

  useEffect(() => {
    if (open) setBookmarks(loadBookmarks())
  }, [open])

  const handleSave = () => {
    const trimmed = name.trim()
    if (!trimmed) return
    // Capture current DataTable sort/search and ModuleScreen search filter
    // Only capture keys matching the current URL's module to avoid restoring unrelated filters
    const currentPath = window.location.pathname
    const filters: Record<string, string> = {}
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i)
        if (!key) continue
        // DataTable keys use the full pathname
        if (key === `datatable.${currentPath}`) {
          const val = localStorage.getItem(key)
          if (val !== null) filters[key] = val
          continue
        }
        // Module search keys use moduleId (format: module.search.<instanceId>.<moduleId>.<subtabId>)
        if (key.startsWith('module.search.') && moduleId && key.includes(`.${moduleId}.`)) {
          const val = localStorage.getItem(key)
          if (val !== null) filters[key] = val
        }
      }
    } catch { /* ignore */ }
    const newBookmark: Bookmark = {
      name: trimmed,
      url: window.location.pathname,
      filters,
      createdAt: Date.now(),
    }
    const next = [...bookmarks.filter((b) => b.name !== trimmed), newBookmark]
    setBookmarks(next)
    saveBookmarks(next)
    setName('')
  }

  const handleLoad = (bookmark: Bookmark) => {
    setName('')
    // Restore captured filters to localStorage before navigating
    try {
      if (bookmark.filters) {
        for (const [key, val] of Object.entries(bookmark.filters)) {
          localStorage.setItem(key, val)
        }
      }
    } catch { /* ignore */ }
    // Navigate to the saved URL without full page reload
    if (navigate) {
      navigate(bookmark.url)
    } else {
      window.location.href = bookmark.url
    }
    onClose()
  }

  const handleDelete = (name: string) => {
    const next = bookmarks.filter((b) => b.name !== name)
    setBookmarks(next)
    saveBookmarks(next)
  }

  if (!open) return null

  return (
    <div className="backdrop" onClick={onClose} style={{ zIndex: 1003 }}>
      <div className="dialog" style={{ maxWidth: '520px' }} onClick={(e) => e.stopPropagation()}>
        <div className="dialog-h">
          <span>Bookmarked Views</span>
          <span className="x" onClick={onClose}>×</span>
        </div>
        <div className="dialog-b" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Bookmark name..."
              style={{ flex: 1, padding: '6px 10px', fontSize: 13 }}
              onKeyDown={(e) => { if (e.key === 'Enter') handleSave() }}
            />
            <button type="button" onClick={handleSave} style={{ padding: '6px 12px', fontSize: 13 }}>Save Current View</button>
          </div>
          <div style={{ maxHeight: '350px', overflow: 'auto' }}>
            {bookmarks.length === 0 && (
              <div style={{ padding: 16, textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
                No bookmarks saved yet.
              </div>
            )}
            {bookmarks.map((b) => (
              <div
                key={b.name}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '8px 10px',
                  borderBottom: '1px solid var(--line-soft)',
                  fontSize: 13,
                }}
              >
                <span>{b.name}</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button type="button" onClick={() => handleLoad(b)} style={{ fontSize: 12, padding: '2px 8px' }}>Load</button>
                  <button type="button" onClick={() => handleDelete(b.name)} style={{ fontSize: 12, padding: '2px 8px', color: 'var(--err, #f85149)' }}>Delete</button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}