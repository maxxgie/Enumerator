import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { navigation } from '../data/navigation'

export function KeyboardShortcuts() {
  const navigate = useNavigate()
  const [isOpen, setIsOpen] = useState(false)

  useEffect(() => {
    const openSearch = () => window.dispatchEvent(new CustomEvent('open-search'))
    const openShortcuts = () => setIsOpen(true)
    const refresh = () => window.dispatchEvent(new CustomEvent('refresh-data'))
    const switchTab = (tabId: string) => {
      const tab = navigation.find((n) => n.id === tabId)
      if (!tab) return
      const firstModule = tab.modules[0]?.id || 'dashboard'
      navigate(`/${tabId}/${firstModule}`)
    }

    // Registered for completeness; help overlay lists the human-readable set.
    void openSearch; void openShortcuts; void refresh; void switchTab

    const handleKeyDown = (e: KeyboardEvent) => {
      // Ignore when typing in inputs/textareas.
      const target = e.target as HTMLElement | null
      const tag = target?.tagName?.toLowerCase()
      const isTyping = tag === 'input' || tag === 'textarea' || target?.isContentEditable

      const mod = e.ctrlKey || e.metaKey
      if (mod && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault()
        openSearch()
        return
      }
      if (mod && e.key === '/') {
        e.preventDefault()
        openShortcuts()
        return
      }
      if (mod && (e.key === 'r' || e.key === 'R')) {
        e.preventDefault()
        refresh()
        return
      }
      if (mod && (e.key === 'b' || e.key === 'B')) {
        e.preventDefault()
        window.dispatchEvent(new CustomEvent('open-bookmarks'))
        return
      }
      if (mod && /^[1-9]$/.test(e.key)) {
        e.preventDefault()
        const idx = parseInt(e.key, 10) - 1
        if (idx < navigation.length) switchTab(navigation[idx].id)
        return
      }
      if (!isTyping && (e.key === '?' )) {
        e.preventDefault()
        openShortcuts()
        return
      }
      if (e.key === 'Escape') {
        setIsOpen(false)
        window.dispatchEvent(new CustomEvent('close-overlays'))
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    const openShortcutsHandler = () => setIsOpen(true)
    window.addEventListener('open-shortcuts', openShortcutsHandler)
    return () => {
      document.removeEventListener('keydown', handleKeyDown)
      window.removeEventListener('open-shortcuts', openShortcutsHandler)
    }
  }, [navigate])

  if (!isOpen) return null

  const rows: { keys: string; description: string }[] = [
    { keys: 'Ctrl / Cmd + K', description: 'Open global search' },
    { keys: 'Ctrl / Cmd + Shift + P', description: 'Open command palette' },
    { keys: 'Ctrl / Cmd + /  or  ?', description: 'Show this shortcuts list' },
    { keys: 'Ctrl / Cmd + R', description: 'Refresh current module data' },
    { keys: 'Ctrl / Cmd + B', description: 'Open bookmarks' },
    { keys: 'Ctrl / Cmd + 1…9', description: 'Switch to top-level tab (Dashboard, Target, …)' },
    { keys: 'Esc', description: 'Close open dialog or overlay' },
  ]

  return (
    <div className="backdrop" onClick={() => setIsOpen(false)} style={{ zIndex: 1000 }}>
      <div
        className="dialog"
        style={{ maxWidth: '520px' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="dialog-h">
          <span>Keyboard Shortcuts</span>
          <span className="x" onClick={() => setIsOpen(false)}>×</span>
        </div>
        <div className="dialog-b" style={{ padding: 0 }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ background: 'var(--bar)' }}>
                <th style={{ textAlign: 'left', padding: '8px 12px', borderBottom: '1px solid var(--line)' }}>Keys</th>
                <th style={{ textAlign: 'left', padding: '8px 12px', borderBottom: '1px solid var(--line)' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.keys}>
                  <td style={{ padding: '8px 12px', borderBottom: '1px solid var(--line-soft)', fontFamily: 'monospace' }}>
                    <kbd style={{ padding: '2px 6px', background: 'var(--bar)', border: '1px solid var(--line)', borderRadius: '2px' }}>
                      {r.keys}
                    </kbd>
                  </td>
                  <td style={{ padding: '8px 12px', borderBottom: '1px solid var(--line-soft)' }}>{r.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div style={{ padding: '12px', color: 'var(--muted)', fontSize: '11px', textAlign: 'center' }}>
            Press Esc or click outside to close.
          </div>
        </div>
      </div>
    </div>
  )
}
