import { useCallback, useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type EngineRow = Record<string, unknown>

interface ConfigField {
  key: string
  label: string
  type: string
  value: unknown
  default: unknown
}

function EngineConfigField({ field, value, onChange }: {
  field: ConfigField
  value: unknown
  onChange: (next: unknown) => void
}) {
  if (field.type === 'boolean') {
    return (
      <label style={{ display: 'flex', flexDirection: 'row', alignItems: 'center', gap: 8 }}>
        <input
          type="checkbox"
          style={{ width: 'auto' }}
          checked={Boolean(value)}
          onChange={(e) => onChange(e.target.checked)}
        />
        {field.label}
      </label>
    )
  }
  if (field.type === 'number') {
    return (
      <label>{field.label}
        <input
          type="number"
          value={value == null ? '' : String(value)}
          onChange={(e) => onChange(e.target.value === '' ? null : Number(e.target.value))}
        />
      </label>
    )
  }
  if (field.type === 'json') {
    return (
      <label style={{ gridColumn: '1 / -1' }}>{field.label} (JSON)
        <textarea
          rows={3}
          value={JSON.stringify(value ?? null, null, 2)}
          onChange={(e) => {
            try { onChange(JSON.parse(e.target.value)) } catch { /* keep previous until valid JSON */ }
          }}
        />
      </label>
    )
  }
  return (
    <label>{field.label}
      <input
        value={value == null ? '' : String(value)}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  )
}

function engineMatches(row: EngineRow, filter: string, typeFilter: string): boolean {
  if (typeFilter !== 'all' && String(row.type) !== typeFilter) return false
  const needle = filter.trim().toLowerCase()
  if (!needle) return true
  return Object.values(row).some((value) => {
    const text = value !== null && typeof value === 'object'
      ? JSON.stringify(value)
      : String(value ?? '')
    return text.toLowerCase().includes(needle)
  })
}

export function EnginesScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [rows, setRows] = useState<EngineRow[]>([])
  const [filter, setFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<string>('')
  const [fields, setFields] = useState<ConfigField[]>([])
  const [values, setValues] = useState<Record<string, unknown>>({})
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<unknown>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/engines')
      const list = Array.isArray(r?.engines) ? r.engines : []
      setRows(list)
      setSelected((prev) => prev || (list.length > 0 ? String(list[0].engine_id) : ''))
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Failed to load engines')
    } finally {
      setLoading(false)
    }
  }, [guiGet, notify])

  const loadConfig = useCallback(async (engineId: string) => {
    if (!engineId) return
    try {
      const r = await guiGet(`/gui/engines/${engineId}/config`)
      if (r?.status === 'ok') {
        setFields(Array.isArray(r.fields) ? r.fields : [])
        setValues(r.values && typeof r.values === 'object' ? r.values : {})
      }
    } catch {
      setFields([])
      setValues({})
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])
  useEffect(() => { if (selected) loadConfig(selected) }, [selected, loadConfig])

  const visibleRows = rows.filter((r) => engineMatches(r, filter, typeFilter))
  // Keep the detail panel in sync with the filter: when the selected engine is
  // hidden by a filter, select the first visible match (or hide details).
  useEffect(() => {
    if (!rows.length) return
    if (selected && visibleRows.some((r) => String(r.engine_id) === selected)) return
    setSelected(visibleRows.length ? String(visibleRows[0].engine_id) : '')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, filter, typeFilter, selected])
  const engineTypes = Array.from(new Set(rows.map((r) => String(r.type || '')).filter(Boolean))).sort()
  const selectedRow = rows.find((r) => String(r.engine_id) === selected) || {}
  const capabilities = Array.isArray(selectedRow.capabilities_list)
    ? selectedRow.capabilities_list
    : String(selectedRow.capabilities || '').split(',').map((s) => s.trim()).filter(Boolean)

  const act = async (action: 'install' | 'update' | 'validate' | 'health') => {
    if (!selected) return
    if ((action === 'install' || action === 'update') &&
        !window.confirm(`${action === 'install' ? 'Install' : 'Update'} ${selected}? This downloads and replaces the engine binary.`)) {
      return
    }
    setBusy(true)
    try {
      const r = await guiPost(`/gui/engines/${selected}/${action}`, { confirm: true })
      setResult(r)
      if (r?.status === 'ok') {
        notify('success', 'Engines', `${selected}: ${action} completed`)
      } else {
        notify('error', 'Engines', r?.error || `${selected}: ${action} failed`)
      }
      await load()
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const saveConfig = async () => {
    if (!selected) return
    setBusy(true)
    try {
      const r = await guiPost(`/gui/engines/${selected}/config`, { values })
      setResult(r)
      if (r?.status === 'ok') {
        notify('success', 'Engines', `${selected}: settings saved`)
        await loadConfig(selected)
      } else {
        notify('error', 'Engines', r?.error || 'Save failed')
      }
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Save failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Engines"
        description="Install, validate, configure and health-check external security engines managed by Enumerator."
        meta={<div>Engines: {visibleRows.length}/{rows.length}</div>}
      />
      <Panel title="Engine Catalog" subtitle="Installation and adapter status">
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter engines (name, capability, id...)"
            aria-label="Filter engines"
            style={{ width: 240 }}
          />
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} aria-label="Filter by engine type">
            <option value="all">All types</option>
            {engineTypes.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <DataTable
          columns={[
            { key: 'engine_id', label: 'Engine' },
            { key: 'name', label: 'Name' },
            { key: 'vendor', label: 'Vendor' },
            { key: 'type', label: 'Type' },
            { key: 'installed', label: 'Installed' },
            { key: 'validated', label: 'Validated' },
            { key: 'version', label: 'Version' },
            { key: 'adapter', label: 'Adapter' },
            { key: 'capabilities', label: 'Capabilities' },
            { key: 'path', label: 'Binary Path' },
          ]}
          data={visibleRows}
          loading={loading}
          emptyText={filter.trim() || typeFilter !== 'all' ? 'No engines match the filter' : undefined}
          onRowClick={(row) => setSelected(String(row.engine_id))}
        />
      </Panel>

      {selected && (
        <Panel title={`Engine: ${selected}`} subtitle={String(selectedRow.name || '')}>
          <div style={{ marginBottom: 8 }}>{String(selectedRow.description || '')}</div>
          {selectedRow.install_hint ? (
            <div style={{ marginBottom: 8 }}>
              <strong>Install:</strong> {String(selectedRow.install_hint)}
            </div>
          ) : null}
          {selectedRow.docs_url ? (
            <div style={{ marginBottom: 8 }}>
              <strong>Docs:</strong>{' '}
              <a href={String(selectedRow.docs_url)} target="_blank" rel="noreferrer">
                {String(selectedRow.docs_url)}
              </a>
            </div>
          ) : null}
          {capabilities.length > 0 && (
            <div style={{ marginBottom: 8 }}>
              <strong>Capabilities:</strong> {capabilities.join(', ')}
            </div>
          )}
          <div className="rowfoot" style={{ marginTop: 10, flexWrap: 'wrap', gap: 8 }}>
            <button className="primary" onClick={() => act('install')} disabled={busy}>Install</button>
            <button className="ghost" onClick={() => act('update')} disabled={busy}>Update</button>
            <button className="ghost" onClick={() => act('validate')} disabled={busy}>Validate</button>
            <button className="ghost" onClick={() => act('health')} disabled={busy}>Health Check</button>
          </div>
        </Panel>
      )}

      {selected && fields.length > 0 && (
        <Panel title="Engine Settings" subtitle="Saved under engines.<id> in config.yaml">
          <div className="formgrid">
            {fields.map((field) => (
              <EngineConfigField
                key={field.key}
                field={field}
                value={values[field.key]}
                onChange={(next) => setValues((prev) => ({ ...prev, [field.key]: next }))}
              />
            ))}
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" onClick={saveConfig} disabled={busy}>Save Settings</button>
          </div>
        </Panel>
      )}

      {result != null && (
        <Panel title="Result">
          <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 320, overflow: 'auto' }}>
            {JSON.stringify(result, null, 2)}
          </pre>
        </Panel>
      )}
    </div>
  )
}
