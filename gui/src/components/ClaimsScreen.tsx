import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function ClaimsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getClaims, initClaim, verifyClaim } = useApi()
  const { notify } = useNotifyStore()
  const [claims, setClaims] = useState<RowData[]>([])
  const [host, setHost] = useState('')
  const [service, setService] = useState('')
  const [instructions, setInstructions] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { const r = await getClaims(); setClaims(Array.isArray(r?.claims) ? r.claims : []) }
    catch { setClaims([]) } finally { setLoading(false) }
  }, [getClaims])

  useEffect(() => { load() }, [load, refreshKey])

  const init = async () => {
    if (!host.trim()) { notify('error', 'Claims', 'Host required'); return }
    setBusy(true)
    try {
      const r = await initClaim({ host: host.trim(), service: service || null })
      if (r?.status === 'ok') { setInstructions(r.instructions); notify('success', 'Claims', `Claim created for ${host}`); await load() }
      else notify('error', 'Claims', r?.error || 'Failed')
    } catch (e) { notify('error', 'Claims', (e as Error)?.message || 'Failed') } finally { setBusy(false) }
  }

  const verify = async (h: string) => {
    setBusy(true)
    try {
      const r = await verifyClaim({ host: h })
      if (r?.status === 'ok') { notify(r.claim?.status === 'confirmed' ? 'success' : 'info', 'Claims', `${h}: ${r.claim?.status}`); await load() }
      else notify('error', 'Claims', r?.error || 'Failed')
    } catch (e) { notify('error', 'Claims', (e as Error)?.message || 'Failed') } finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader title="Claims" description="Prove control of dangling resources via canary verification."
        meta={<div>Claims: {claims.length}</div>} />
      <Panel title="New Claim">
        <div className="rowfoot" style={{ gap: 10 }}>
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="host (e.g. stale.example.com)" style={{ flex: 1 }} />
          <input value={service} onChange={(e) => setService(e.target.value)} placeholder="service (optional)" />
          <button className="primary" onClick={init} disabled={busy}>Create</button>
        </div>
        {instructions != null && <pre className="jsont">{JSON.stringify(instructions, null, 2)}</pre>}
      </Panel>
      <div className="section-title">Existing Claims</div>
      <DataTable
        columns={[
          { key: 'host', label: 'Host' }, { key: 'service', label: 'Service' },
          { key: 'status', label: 'Status' }, { key: 'token', label: 'Token' },
          { key: 'actions', label: '' }
        ]}
        data={claims.map((c) => ({ ...c, actions: <button className="ghost" onClick={() => verify(String(c.host ?? ''))} disabled={busy}>Verify</button> }))}
        loading={loading}
      />
    </div>
  )
}