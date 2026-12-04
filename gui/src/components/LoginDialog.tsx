import React, { useState } from 'react'

interface LoginDialogProps {
  onLogin: (user: { name: string; role: string }) => void
}

export function LoginDialog({ onLogin }: LoginDialogProps) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (username && password) {
      // Demo: accept any credentials
      onLogin({ name: username, role: 'admin' })
    } else {
      setError('Please enter username and password')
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
        {error && <div style={{ color: 'var(--bad)', fontSize: 11, marginBottom: 8 }}>{error}</div>}
        <label>Username</label>
        <input
          type="text"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="admin"
          autoFocus
        />
        <label>Password</label>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="••••••••"
        />
        <button type="submit" className="primary">Sign In</button>
        <div className="foot">
          <span>v0.5.0</span>
          <span>Local DB: scanner.db</span>
        </div>
      </form>
    </div>
  )
}