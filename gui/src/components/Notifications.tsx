import { useState } from 'react'

interface Notification {
  id: string
  type: 'info' | 'success' | 'warning' | 'error'
  title: string
  message: string
  timestamp: Date
  read: boolean
}

const MOCK_NOTIFICATIONS: Notification[] = [
  { id: '1', type: 'success', title: 'Scan Completed', message: 'Full security scan finished for example.com', timestamp: new Date(Date.now() - 1000 * 60 * 5), read: false },
  { id: '2', type: 'warning', title: 'Rate Limit', message: 'Approaching rate limit for crt.sh (45/50 req/min)', timestamp: new Date(Date.now() - 1000 * 60 * 15), read: false },
  { id: '3', type: 'error', title: 'DNS Resolution Failed', message: 'Failed to resolve stale.example.com: NXDOMAIN', timestamp: new Date(Date.now() - 1000 * 60 * 30), read: true },
  { id: '4', type: 'info', title: 'New Finding', message: 'Critical: Subdomain takeover on cdn.example.com', timestamp: new Date(Date.now() - 1000 * 60 * 60 * 2), read: true },
  { id: '5', type: 'success', title: 'Report Generated', message: 'Executive summary PDF ready for download', timestamp: new Date(Date.now() - 1000 * 60 * 60 * 24), read: true }
]

export function Notifications() {
  const [isOpen, setIsOpen] = useState(false)
  const [notifications, setNotifications] = useState<Notification[]>(MOCK_NOTIFICATIONS)
  const unreadCount = notifications.filter(n => !n.read).length

  const markRead = (id: string) => {
    setNotifications(prev => prev.map(n => n.id === id ? { ...n, read: true } : n))
  }

  const markAllRead = () => {
    setNotifications(prev => prev.map(n => ({ ...n, read: true })))
  }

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
            position: 'absolute',
            top: 2,
            right: 2,
            width: '16px',
            height: '16px',
            borderRadius: '50%',
            background: 'var(--bad)',
            color: '#fff',
            fontSize: '9px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </button>

      {isOpen && (
        <div className="backdrop" onClick={() => setIsOpen(false)} style={{ zIndex: 70 }}>
          <div
            className="dialog"
            style={{ maxWidth: '480px', maxHeight: '70vh', margin: 'auto 20px' }}
            onClick={e => e.stopPropagation()}
          >
            <div className="dialog-h">
              <span>Notifications</span>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                {unreadCount > 0 && (
                  <button className="ghost" onClick={markAllRead} style={{ padding: '2px 8px', fontSize: '10px' }}>
                    Mark all read
                  </button>
                )}
                <span className="x" onClick={() => setIsOpen(false)}>×</span>
              </div>
            </div>
            <div className="dialog-b" style={{ padding: 0, maxHeight: '50vh', overflow: 'auto' }}>
              {notifications.length === 0 ? (
                <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>
                  No notifications
                </div>
              ) : (
                notifications.map(n => (
                  <button
                    key={n.id}
                    onClick={() => markRead(n.id)}
                    style={{
                      width: '100%',
                      textAlign: 'left',
                      padding: '12px 16px',
                      border: 'none',
                      background: n.read ? 'transparent' : 'var(--burp-tint)',
                      color: 'var(--text)',
                      fontSize: '12px',
                      cursor: 'pointer',
                      borderBottom: '1px solid var(--line-soft)'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                      <span style={{
                        fontWeight: 600,
                        color: n.type === 'error' ? 'var(--bad)' :
                               n.type === 'warning' ? 'var(--burp)' :
                               n.type === 'success' ? 'var(--ok)' : 'var(--text)'
                      }}>
                        {n.title}
                      </span>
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