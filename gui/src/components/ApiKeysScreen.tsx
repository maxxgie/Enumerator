import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function ApiKeysScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { listApiKeys, generateApiKey, revokeApiKey } = useApi()
  const { notify } = useNotifyStore()
  const [keys, setKeys] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [username, setUsername] = useState('admin')
  const [scopes, setScopes] = useState('*')
  const [expiresAt, setExpiresAt] = useState('')
  const [lastKey, setLastKey] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await listApiKeys()
      setKeys(Array.isArray(r?.keys) ? r.keys : [])
    } catch {
      setKeys([])
    } finally {
      setLoading(false)
    }
  }, [listApiKeys])

  useEffect(() => { load() }, [load, refreshKey])

  const generate = async () => {
    if (!username.trim()) { notify('error', 'API Keys', 'Username required'); return }
    setBusy(true)
    try {
      const scopeList = scopes.split(',').map((s) => s.trim()).filter(Boolean)
      const r = await generateApiKey({ username: username.trim(), scopes: scopeList.length ? scopeList : null, expires_at: expiresAt || null })
      if (r?.status === 'ok') {
        setLastKey(r.key)
        notify('success', 'API Keys', `Key issued for ${r.username}`)
        setExpiresAt('')
        await load()
      } else {
        notify('error', 'API Keys', r?.error || 'Failed to issue key')
      }
    } catch (e) {
      notify('error', 'API Keys', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (prefix: string) => {
    setBusy(true)
    try {
      const r = await revokeApiKey(prefix)
      if (r?.status === 'ok') {
        notify('info', 'API Keys', `Revoked ${prefix}`)
        await load()
      } else {
        notify('error', 'API Keys', r?.error || 'Failed to revoke')
      }
    } catch (e) {
      notify('error', 'API Keys', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="API Keys"
        description="Issue scoped API keys and revoke access."
        meta={<div>Keys: {keys.length}</div>}
      />

      <Panel title="Issue New Key">
        <div className="formgrid">
          <label>Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="admin" />
          </label>
          <label>Scopes (comma-separated)
            <input value={scopes} onChange={(e) => setScopes(e.target.value)} placeholder="*" />
          </label>
          <label>Expires At (ISO-8601, optional)
            <input value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} placeholder="2027-01-01T00:00:00Z" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={generate} disabled={busy}>Generate Key</button>
        </div>
        {lastKey && (
          <div className="keyreveal">
            <div className="keyreveal-label">New key (copy now — shown once):</div>
            <code>{lastKey}</code>
          </div>
        )}
      </Panel>

      <div className="section-title">Existing Keys</div>
      <DataTable
        columns={[
          { key: 'key_prefix', label: 'Prefix' },
          { key: 'scopes', label: 'Scopes' },
          { key: 'expires_at', label: 'Expires' },
          { key: 'revoked', label: 'Revoked' },
          { key: 'created_at', label: 'Created' },
          { key: 'actions', label: '' }
        ]}
        data={keys.map((k) => ({ ...k, scopes: Array.isArray(k.scopes) ? k.scopes.join(', ') : k.scopes, actions: k.revoked ? null : <button className="ghost" onClick={() => revoke(String(k.key_prefix ?? ''))} disabled={busy}>Revoke</button> }))}
        loading={loading}
      />
    </div>
  )
}