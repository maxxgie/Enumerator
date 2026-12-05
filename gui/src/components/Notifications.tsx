import { useEffect, useState } from 'react'
import { useNotifyStore } from '../store/notifyStore'

export function Notifications() {
  const [isOpen, setIsOpen] = useState(false)
  const { notices, markRead, markAllRead } = useNotifyStore()
  const unreadCount = notices.filter((n) => !n.read).length

  // Allow the toolbar to open the panel via a custom event.
  useEffect(() => {
    const open = () => setIsOpen(true)
    window.addEventListener('open-notifications', open)
    return () => window.removeEventListener('open-notifications', open)
  }, [])

  const formatTime = (date: Date) => {
    const diff = Date.now() - date.getTime()
    const mins = Math.floor(diff / 60000)
    const hours = Math.floor(diff / 3600000)
    const days = Math.floor(diff / 86400000)
    if (mins < 1) return 'Just now'
    if (mins < 60) return `${mins}m ago`
    if (hours < 24) return `${hours}h ago`
    return `${days}d ago`
  }

  return (
    <>
      <button
        className="ghost"
        onClick={() => setIsOpen(!isOpen)}
        style={{ position: 'relative', minWidth: '36px' }}
        aria-label={`Notifications${unreadCount > 0 ? ` (${unreadCount} unread)` : ''}`}
      >
        🔔
        {unreadCount > 0 && (
          <span style={{
            position: 'absolute', top: 2, right: 2, width: '16px', height: '16px',
            borderRadius: '50%', background: 'var(--bad)', color: '#fff', fontSize: '9px',
            display: 'flex', alignItems: 'center', justifyContent: 'center'
          }}>
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </button>

      {isOpen && (
        <div className="backdrop" onClick={() => setIsOpen(false)} style={{ zIndex: 70 }}>
          <div className="dialog" style={{ maxWidth: '480px', maxHeight: '70vh', margin: 'auto 20px' }} onClick={(e) => e.stopPropagation()}>
            <div className="dialog-h">
              <span>Notifications</span>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                {unreadCount > 0 && (
                  <button className="ghost" onClick={markAllRead} style={{ padding: '2px 8px', fontSize: '10px' }}>Mark all read</button>
                )}
                <span className="x" onClick={() => setIsOpen(false)}>×</span>
              </div>
            </div>
            <div className="dialog-b" style={{ padding: 0, maxHeight: '50vh', overflow: 'auto' }}>
              {notices.length === 0 ? (
                <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>No notifications</div>
              ) : (
                notices.map((n) => (
                  <button
                    key={n.id}
                    onClick={() => markRead(n.id)}
                    style={{
                      width: '100%', textAlign: 'left', padding: '12px 16px', border: 'none',
                      background: n.read ? 'transparent' : 'var(--burp-tint)', color: 'var(--text)',
                      fontSize: '12px', cursor: 'pointer', borderBottom: '1px solid var(--line-soft)'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                      <span style={{
                        fontWeight: 600,
                        color: n.type === 'error' ? 'var(--bad)' : n.type === 'warning' ? 'var(--burp)' : n.type === 'success' ? 'var(--ok)' : 'var(--text)'
                      }}>{n.title}</span>
                      <span style={{ color: 'var(--muted)', fontSize: '10px' }}>{formatTime(n.timestamp)}</span>
                    </div>
                    <div style={{ color: 'var(--muted)', fontSize: '11px' }}>{n.message}</div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </>
  )
}

export function Toasts() {
  const { toasts, dismissToast } = useNotifyStore()
  useEffect(() => {
    if (!toasts.length) return
    const timers = toasts.map((t) => setTimeout(() => dismissToast(t.id), 4000))
    return () => timers.forEach(clearTimeout)
  }, [toasts, dismissToast])

  return (
    <div style={{ position: 'fixed', right: '16px', bottom: '28px', display: 'flex', flexDirection: 'column', gap: '8px', zIndex: 90 }}>
      {toasts.map((t) => (
        <div
          key={t.id}
          onClick={() => dismissToast(t.id)}
          style={{
            minWidth: '260px', maxWidth: '380px', padding: '10px 14px', borderRadius: '4px',
            background: 'var(--panel)', border: '1px solid var(--line)',
            borderLeft: `4px solid ${t.type === 'error' ? 'var(--bad)' : t.type === 'warning' ? 'var(--burp)' : t.type === 'success' ? 'var(--ok)' : 'var(--accent, #007ACC)'}`,
            color: 'var(--text)', fontSize: '12px', cursor: 'pointer', boxShadow: '0 4px 16px rgba(0,0,0,0.25)'
          }}
        >
          {t.message}
        </div>
      ))}
    </div>
  )
}