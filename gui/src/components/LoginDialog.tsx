import React, { useState } from 'react'
import { useApi } from '../hooks/useApi'

interface LoginDialogProps {
  onLogin: (user: { name: string; role: string }) => void
  context?: { title: string; subtitle?: string }
}

export function LoginDialog({ onLogin, context }: LoginDialogProps) {
  const { login, setup } = useApi()
  const [mode, setMode] = useState<'login' | 'setup'>('login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (!username || !password) {
      setError('Please enter username and password')
      return
    }
    setBusy(true)
    const res = mode === 'setup'
      ? await setup(username, email, password)
      : await login(username, password, totp || undefined)
    setBusy(false)
    if (res.ok && res.user) {
      onLogin(res.user)
    } else {
      setError(res.error || 'Authentication failed')
    }
  }

  return (
    <div className="loginwrap">
      <form className="login" onSubmit={handleSubmit}>
        <div className="brandline">
          <div style={{ width: 28, height: 28, background: 'var(--burp)', color: '#fff', display: 'grid', placeItems: 'center', fontWeight: 800, fontSize: 11, borderRadius: 2 }}>TS</div>
          <h1>Takeover Scanner</h1>
        </div>
        <p>Security Workstation — Local Web UI</p>
        {context && (
          <div style={{ border: '1px solid var(--line)', background: 'var(--bar)', borderRadius: 3, padding: '8px 10px', marginBottom: 10 }}>
            <div style={{ fontSize: 11, color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: 0.5 }}>Authentication required</div>
            <div style={{ fontSize: 13, fontWeight: 600 }}>{context.title}</div>
            {context.subtitle && <div style={{ fontSize: 11, color: 'var(--muted)' }}>{context.subtitle}</div>}
          </div>
        )}
        {error && <div style={{ color: 'var(--bad)', fontSize: 11, marginBottom: 8 }}>{error}</div>}
        <label>Username</label>
        <input
          type="text"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="admin"
          autoFocus
        />
        {mode === 'setup' && (
          <>
            <label>Email</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@localhost"
            />
          </>
        )}
        <label>Password</label>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="••••••••"
        />
        {mode === 'login' && (
          <>
            <label>TOTP (if enabled)</label>
            <input
              type="text"
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              placeholder="000000"
              inputMode="numeric"
            />
          </>
        )}
        <button type="submit" className="primary" disabled={busy}>
          {busy ? '…' : mode === 'setup' ? 'Create Account' : 'Sign In'}
        </button>
        <div className="foot">
          <span>v0.5.0</span>
          {mode === 'login' ? (
            <span>
              <a href="#" onClick={(e) => { e.preventDefault(); setMode('setup'); setError('') }}>
                First-run setup
              </a>
            </span>
          ) : (
            <span>
              <a href="#" onClick={(e) => { e.preventDefault(); setMode('login'); setError('') }}>
                Back to sign in
              </a>
            </span>
          )}
        </div>
      </form>
    </div>
  )
}