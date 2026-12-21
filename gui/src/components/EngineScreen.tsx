import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type EngineRow = {
  engine_id: string
  name: string
  vendor: string
  type: string
  installed: boolean
  validated: boolean
  version: string
  platform: string
  architecture: string
  path: string
}

export function EngineScreen({ refreshKey }: { refreshKey: number }) {
  const { notify } = useNotifyStore()
  const { listEngines, installEngine, updateEngine } = useApi()
  const [engines, setEngines] = useState<EngineRow[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState<Record<string, boolean>>({})

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const rows = await listEngines()
      setEngines(
        rows.map((r: Record<string, unknown>) => ({
          engine_id: String(r.engine_id ?? ''),
          name: String(r.name ?? ''),
          vendor: String(r.vendor ?? ''),
          type: String(r.type ?? ''),
          installed: Boolean(r.installed),
          validated: Boolean(r.validated),
          version: String(r.version ?? 'unknown'),
          platform: String(r.platform ?? 'unknown'),
          architecture: String(r.architecture ?? 'unknown'),
          path: String(r.path ?? 'not found'),
        }))
      )
    } catch (e) {
      notify('error', 'Engines', `Failed to load engines: ${e}`)
    } finally {
      setLoading(false)
    }
  // refreshKey intentionally re-runs the load when the parent bumps it.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [listEngines, notify, refreshKey])

  useEffect(() => {
    void load()
  }, [load])

  const handleInstall = useCallback(async (engineId: string) => {
    setBusy((b) => ({ ...b, [engineId]: true }))
    try {
      const res = await installEngine(engineId)
      if (res?.status === 'ok' || res?.engine?.installed) {
        notify('success', 'Install', `${engineId} installed`)
        void load()
      } else {
        notify('error', 'Install', `${engineId}: ${res?.error ?? 'failed'}`)
      }
    } catch (e) {
      notify('error', 'Install', `${engineId}: ${e}`)
    } finally {
      setBusy((b) => { const next = { ...b }; delete next[engineId]; return next })
    }
  }, [installEngine, load, notify])

  const handleUpdate = useCallback(async (engineId: string) => {
    setBusy((b) => ({ ...b, [engineId]: true }))
    try {
      const res = await updateEngine(engineId)
      if (res?.status === 'ok' || res?.engine?.validated) {
        notify('success', 'Update', `${engineId} updated`)
        void load()
      } else {
        notify('error', 'Update', `${engineId}: ${res?.error ?? 'failed'}`)
      }
    } catch (e) {
      notify('error', 'Update', `${engineId}: ${e}`)
    } finally {
      setBusy((b) => { const next = { ...b }; delete next[engineId]; return next })
    }
  }, [updateEngine, load, notify])

  const columns = [
    { key: 'engine_id', label: 'Engine' },
    { key: 'name', label: 'Name' },
    { key: 'vendor', label: 'Vendor' },
    { key: 'type', label: 'Type' },
    { key: 'installed', label: 'Installed' },
    { key: 'validated', label: 'Validated' },
    { key: 'version', label: 'Version' },
    { key: 'platform', label: 'Platform' },
    { key: 'architecture', label: 'Architecture' },
    { key: 'path', label: 'Binary Path' },
    { key: 'actions', label: 'Actions' },
  ]

  const data = engines.map((e) => ({
    ...e,
    installed: e.installed ? 'Yes' : 'No',
    validated: e.validated ? 'Yes' : 'No',
    actions: (
      <div style={{ display: 'flex', gap: 6 }}>
        <button
          className={e.installed ? 'ghost' : 'primary'}
          onClick={() => void handleInstall(e.engine_id)}
          disabled={busy[e.engine_id] || e.installed}
        >
          {busy[e.engine_id] ? 'Working…' : e.installed ? 'Installed' : 'Install'}
        </button>
        <button
          className="ghost"
          onClick={() => void handleUpdate(e.engine_id)}
          disabled={busy[e.engine_id] || !e.installed}
        >
          {busy[e.engine_id] ? 'Working…' : 'Update'}
        </button>
      </div>
    ),
  } as Record<string, unknown>))

  return (
    <div style={{ padding: 20 }}>
      <PageHeader
        title="Engines"
        description="Install, update, validate and manage external security engines."
      />
      <Panel title="Installed Engines">
        <DataTable columns={columns} data={data} loading={loading} />
        <p style={{ marginTop: 10, fontSize: 12, color: 'var(--muted, #666)' }}>
          Engines are isolated under <code>engines/</code> and executed through
          the engine ecosystem. Subfinder (ProjectDiscovery) is detected
          automatically when <code>engines/subfinder/subfinder.exe</code> is
          present.
        </p>
      </Panel>
    </div>
  )
}

export default EngineScreen
