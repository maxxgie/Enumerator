import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function IntegrationsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { listIntegrations, saveIntegration } = useApi()
  const { notify } = useNotifyStore()
  const [rows, setRows] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [type, setType] = useState('')
  const [endpoint, setEndpoint] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await listIntegrations()
      setRows(Array.isArray(r) ? r : [])
    } catch {
      setRows([])
    } finally {
      setLoading(false)
    }
  }, [listIntegrations])

  useEffect(() => { load() }, [load, refreshKey])

  const save = async () => {
    if (!name.trim()) { notify('error', 'Integrations', 'Name required'); return }
    setBusy(true)
    try {
      const body: { name: string; type?: string; endpoint?: string } = { name: name.trim() }
      if (type.trim()) body.type = type.trim()
      if (endpoint.trim()) body.endpoint = endpoint.trim()
      const r = await saveIntegration(body)
      if (r?.status === 'saved') {
        notify('success', 'Integrations', `Saved integration "${name.trim()}"`)
        setName(''); setType(''); setEndpoint('')
        await load()
      } else {
        notify('error', 'Integrations', r?.error || 'Failed to save integration')
      }
    } catch (e) {
      notify('error', 'Integrations', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Integrations"
        description="Third-party integrations and webhooks used to enrich and export findings."
        meta={<div>Integrations: {rows.length}</div>}
      />

      <Panel title="Add / Update Integration">
        <div className="formgrid">
          <label>Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="slack-alerts" />
          </label>
          <label>Type
            <input value={type} onChange={(e) => setType(e.target.value)} placeholder="webhook" />
          </label>
          <label>Endpoint (optional)
            <input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://hooks.example.com/..." />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={save} disabled={busy}>Save Integration</button>
        </div>
      </Panel>

      <div className="section-title">Configured Integrations</div>
      <DataTable
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'type', label: 'Type' },
          { key: 'endpoint', label: 'Endpoint' }
        ]}
        data={rows}
        loading={loading}
      />
    </div>
  )
}