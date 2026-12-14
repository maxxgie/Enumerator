import { useState } from 'react'
import { useApi } from '../hooks/useApi'

interface ProjectDialogProps {
  onCreated: (programId: number | null, name: string) => void
  onCancel?: () => void
}

export function ProjectDialog({ onCreated, onCancel }: ProjectDialogProps) {
  const { createProgram, addScopeRule } = useApi()
  const [name, setName] = useState('')
  const [platform, setPlatform] = useState('private')
  const [url, setUrl] = useState('')
  const [domains, setDomains] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async () => {
    if (!name.trim()) { setError('Project name is required'); return }
    setBusy(true); setError(null)
    try {
      const res = await createProgram({ name: name.trim(), platform, url: url.trim() })
      const pid = res?.result?.id ?? null
      const list = domains.split(/[\s,]+/).map(d => d.trim()).filter(Boolean)
      for (const value of list) {
        try { await addScopeRule(pid as number, { kind: 'allow', target_type: 'domain', value, source: 'manual' }) } catch { /* skip bad rule */ }
      }
      onCreated(pid, name.trim())
    } catch (e) {
      setError((e as Error)?.message || 'Failed to create project')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="backdrop">
      <div className="dialog" style={{ maxWidth: '560px' }}>
        <div className="dialog-h">
          <span>New Project</span>
          {onCancel && <span className="x" onClick={onCancel}>×</span>}
        </div>
        <div className="dialog-b" style={{ padding: '24px' }}>
          <h2 style={{ margin: '0 0 8px', fontSize: '18px' }}>Create a project for this hunt</h2>
          <p style={{ margin: '0 0 16px', color: 'var(--muted)', fontSize: '13px' }}>
            The project scopes every module, scan and finding to these domains for this session.
          </p>
          {error && <div style={{ color: 'var(--bad)', fontSize: 11, marginBottom: 8 }}>{error}</div>}
          <label>Project Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Bug Bounty" autoFocus />
          <div style={{ display: 'flex', gap: '12px', marginTop: '12px' }}>
            <div style={{ flex: 1 }}>
              <label>Platform</label>
              <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
                <option value="private">Private</option>
                <option value="public">Public</option>
                <option value="internal">Internal</option>
              </select>
            </div>
            <div style={{ flex: 2 }}>
              <label>URL (optional)</label>
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://acme.com" />
            </div>
          </div>
          <label style={{ marginTop: '12px' }}>Scope Domains</label>
          <textarea
            value={domains}
            onChange={(e) => setDomains(e.target.value)}
            placeholder="acme.com&#10;*.acme.com"
            rows={3}
            style={{ width: '100%' }}
          />
          <p style={{ fontSize: '11px', color: 'var(--muted)' }}>One per line or comma-separated.</p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '16px' }}>
            {onCancel && <button className="ghost" onClick={onCancel} disabled={busy}>Cancel</button>}
            <button className="primary" onClick={submit} disabled={busy}>{busy ? 'Creating…' : 'Create Project'}</button>
          </div>
        </div>
      </div>
    </div>
  )
}