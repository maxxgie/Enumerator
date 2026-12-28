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

function StatusBadge({ ok, labelOk, labelNo }: { ok: boolean; labelOk: string; labelNo: string }) {
  return (
    <span
      className="tag"
      style={{
        background: ok ? 'rgba(46, 160, 67, 0.18)' : 'rgba(248, 81, 73, 0.18)',
        color: ok ? 'var(--ok, #3fb950)' : 'var(--err, #f85149)'
      }}
    >
      {ok ? labelOk : labelNo}
    </span>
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
  const { guiGet, guiPost, platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [rows, setRows] = useState<EngineRow[]>([])
  const [adapters, setAdapters] = useState<EngineRow[]>([])
  const [registrySummary, setRegistrySummary] = useState<Record<string, unknown>>({})
  const [registryBusy, setRegistryBusy] = useState(false)
  const [filter, setFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<string>('')
  const [fields, setFields] = useState<ConfigField[]>([])
  const [values, setValues] = useState<Record<string, unknown>>({})
  const [busy, setBusy] = useState(false)
  const [busyAction, setBusyAction] = useState<string>('')
  const [result, setResult] = useState<unknown>(null)
  const [checking, setChecking] = useState(false)

  const loadRegistry = useCallback(async () => {
    try {
      const r = await platformCall('GET', '/platform/engine-registry/list')
      const body = (r?.result ?? r ?? {}) as Record<string, unknown>
      setAdapters(Array.isArray(body.adapters) ? (body.adapters as EngineRow[]) : [])
      setRegistrySummary(body.summary && typeof body.summary === 'object'
        ? (body.summary as Record<string, unknown>) : {})
    } catch {
      setAdapters([])
      setRegistrySummary({})
    }
  }, [platformCall])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [r] = await Promise.all([guiGet('/gui/engines'), loadRegistry()])
      const list = Array.isArray(r?.engines) ? r.engines : []
      setRows(list)
      setSelected((prev) => prev || (list.length > 0 ? String(list[0].engine_id) : ''))
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Failed to load engines')
    } finally {
      setLoading(false)
    }
  }, [guiGet, loadRegistry, notify])

  const checkAdapters = async () => {
    setRegistryBusy(true)
    try {
      const r = await platformCall('POST', '/platform/engine-registry/health-check', { body: {} })
      const body = (r?.result ?? r ?? {}) as Record<string, unknown>
      if (body.status === 'ok') {
        const s = (body.summary && typeof body.summary === 'object'
          ? body.summary : {}) as Record<string, unknown>
        notify('success', 'Engines', `Adapter health: ${s.ready ?? 0} ready, ${s.not_installed ?? 0} not installed, ${s.error ?? 0} error`)
        await loadRegistry()
      } else {
        notify('error', 'Engines', String(body.error || 'Adapter health check failed'))
      }
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Adapter health check failed')
    } finally {
      setRegistryBusy(false)
    }
  }

  const checkLatest = async () => {
    if (!selected) return
    setBusy(true)
    setBusyAction('latest')
    try {
      const r = await guiPost(`/gui/engines/${selected}/latest`, {})
      setResult(r)
      if (r?.status === 'ok') {
        notify('info', 'Engines', `${selected}: latest upstream version ${r.latest || '(n/a)'}`)
      } else {
        notify('error', 'Engines', r?.error || 'Version lookup failed')
      }
      await load()
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Request failed')
    } finally {
      setBusy(false)
      setBusyAction('')
    }
  }

  // Validate every installed engine in one pass (sequential so the backend
  // is not hit with a burst of subprocesses).
  const validateAll = async () => {
    const targets = rows.filter((r) => r.installed && r.install_method !== 'builtin')
    if (!targets.length) { notify('info', 'Engines', 'No installed external engines to validate'); return }
    setChecking(true)
    let okCount = 0
    const failures: string[] = []
    for (const row of targets) {
      const id = String(row.engine_id)
      setBusyAction(`validate:${id}`)
      try {
        const r = await guiPost(`/gui/engines/${id}/validate`, { confirm: true })
        if (r?.status === 'ok') okCount += 1
        else failures.push(`${id}: ${r?.error || 'invalid'}`)
      } catch (e) {
        failures.push(`${id}: ${(e as Error)?.message || 'request failed'}`)
      }
    }
    setChecking(false)
    setBusyAction('')
    if (failures.length) {
      notify('warning', 'Engines', `${okCount}/${targets.length} valid — ${failures[0]}`)
    } else {
      notify('success', 'Engines', `${okCount}/${targets.length} engines validated`)
    }
    await load()
    if (selected) await loadConfig(selected)
  }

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

  const adapterMap = new Map(adapters.map((a) => [String(a.engine_id), a]))
  const mergedRows = rows.length || adapters.length
    ? Array.from(new Set([...rows.map((r) => String(r.engine_id)), ...adapters.map((a) => String(a.engine_id))]))
        .map((id) => {
          const r = rows.find((x) => String(x.engine_id) === id) || ({} as EngineRow)
          const a = (adapterMap.get(id) || {}) as EngineRow
          return {
            ...r,
            engine_id: id,
            name: r.name || a.name,
            adapter_status: a.status,
            adapter_type: a.engine_type,
            adapter_binary: a.binary_name,
            adapter_capabilities: Array.isArray(a.capabilities)
              ? (a.capabilities as unknown[]).join(', ')
              : String(a.capabilities ?? ''),
          } as EngineRow
        })
    : []
  const visibleRows = mergedRows.filter((r) => engineMatches(r, filter, typeFilter))
  // Keep the detail panel in sync with the filter: when the selected engine is
  // hidden by a filter, select the first visible match (or hide details).
  useEffect(() => {
    if (!rows.length) return
    if (selected && visibleRows.some((r) => String(r.engine_id) === selected)) return
    setSelected(visibleRows.length ? String(visibleRows[0].engine_id) : '')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, filter, typeFilter, selected])
  const engineTypes = Array.from(new Set(rows.map((r) => String(r.type || '')).filter(Boolean))).sort()
  const selectedRow = mergedRows.find((r) => String(r.engine_id) === selected) || {}
  const capabilities = Array.isArray(selectedRow.capabilities_list)
    ? selectedRow.capabilities_list
    : String(selectedRow.capabilities || '').split(',').map((s) => s.trim()).filter(Boolean)

  const act = async (action: 'install' | 'update' | 'validate' | 'health') => {
    if (!selected) return
    const installed = Boolean(selectedRow.installed)
    const method = String(selectedRow.install_method || '')
    const needsDownload = action === 'install' || action === 'update'
    if (needsDownload && method === 'builtin') {
      notify('info', 'Engines', `${selected} is built in — no download needed`)
      return
    }
    if (needsDownload && method === 'bundled') {
      notify('info', 'Engines', `${selected} is bundled with Enumerator — validate or health-check it instead`)
      return
    }
    if (needsDownload) {
      const verb = action === 'install' ? (installed ? 'Reinstall' : 'Install') : 'Update'
      const msg = action === 'install' && installed
        ? `${verb} ${selected}? This downloads and replaces the existing binary.`
        : action === 'update'
          ? `${verb} ${selected} to the latest release? This downloads and replaces the existing binary.`
          : `${verb} ${selected}? This downloads the engine from its official source.`
      if (!window.confirm(msg)) return
    }
    setBusy(true)
    setBusyAction(action)
    try {
      const r = await guiPost(`/gui/engines/${selected}/${action}`, { confirm: true })
      setResult(r)
      if (r?.status === 'ok') {
        notify('success', 'Engines', `${selected}: ${action} completed`)
      } else {
        notify('error', 'Engines', `${selected}: ${r?.error || `${action} failed`}`)
      }
      await load()
      if (selected && action === 'validate') await loadConfig(selected)
    } catch (e) {
      notify('error', 'Engines', (e as Error)?.message || 'Request failed')
    } finally {
      setBusy(false)
      setBusyAction('')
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
        meta={
          <>
            <div>Engines: {visibleRows.length}/{rows.length}</div>
            <div>Installed: {rows.filter((r) => r.installed).length} · Validated: {rows.filter((r) => r.validated && r.installed).length}</div>
          </>
        }
      />
      <Panel title="Engines" subtitle="Installation, adapter status and health">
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
          <button className="ghost" onClick={() => load()} disabled={loading || busy}>Refresh</button>
          <button className="ghost" onClick={validateAll} disabled={checking || busy}>
            {checking ? `Validating ${busyAction.replace('validate:', '')}…` : 'Validate All Installed'}
          </button>
          <span className="tag">total={String(registrySummary.total_engines ?? adapters.length)}</span>
          <span className="tag">ready={String(registrySummary.ready ?? 0)}</span>
          <span className="tag">not_installed={String(registrySummary.not_installed ?? 0)}</span>
          <span className="tag">error={String(registrySummary.error ?? 0)}</span>
          <span className="tag">unknown={String(registrySummary.unknown ?? 0)}</span>
          <button className="ghost" onClick={() => loadRegistry()} disabled={registryBusy}>Refresh Registry</button>
          <button className="ghost" onClick={checkAdapters} disabled={registryBusy}>
            {registryBusy ? 'Checking…' : 'Run Adapter Health Checks'}
          </button>
        </div>
        <DataTable
          columns={[
            { key: 'engine_id', label: 'Engine' },
            { key: 'name', label: 'Name' },
            { key: 'vendor', label: 'Vendor' },
            { key: 'type', label: 'Type' },
            { key: 'installed_display', label: 'Installed' },
            { key: 'validated_display', label: 'Validated' },
            { key: 'version', label: 'Version' },
            { key: 'latest_version', label: 'Latest' },
            { key: 'adapter', label: 'Adapter' },
            { key: 'capabilities', label: 'Capabilities' },
            { key: 'path', label: 'Binary Path' },
            { key: 'adapter_type', label: 'Adapter Type' },
            { key: 'adapter_status', label: 'Status' },
            { key: 'adapter_binary', label: 'Binary' },
          ]}
          data={visibleRows.map((row) => ({
            ...row,
            installed_display: <StatusBadge ok={Boolean(row.installed)} labelOk="yes" labelNo="no" />,
            validated_display: <StatusBadge ok={Boolean(row.validated) && Boolean(row.installed)} labelOk="yes" labelNo="no" />,
          }))}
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
          <div className="kv" style={{ marginBottom: 8, fontSize: '11px', gridTemplateColumns: '160px 1fr' }}>
            <div>Install method</div><div>{String(selectedRow.install_method || '—')}</div>
            <div>Installed binary</div><div>{selectedRow.installed ? String(selectedRow.path || 'yes') : 'not installed'}</div>
            <div>Version</div><div>{String(selectedRow.version || '—')} {selectedRow.latest_version ? `(latest: ${String(selectedRow.latest_version)})` : ''}</div>
            {selectedRow.update_available ? <><div>Update</div><div>{`v${String(selectedRow.latest_version)} available`}</div></> : null}
            {selectedRow.last_error ? <><div>Last error</div><div style={{ color: 'var(--err, #f85149)' }}>{String(selectedRow.last_error)}</div></> : null}
          </div>
          <div className="rowfoot" style={{ marginTop: 10, flexWrap: 'wrap', gap: 8 }}>
            <button className="primary" onClick={() => act('install')} disabled={busy}>
              {busy && busyAction === 'install' ? 'Installing…' : String(selectedRow.installed) ? 'Reinstall' : 'Install'}
            </button>
            <button className="ghost" onClick={() => act('update')} disabled={busy}>
              {busy && busyAction === 'update' ? 'Updating…' : 'Update'}
            </button>
            <button className="ghost" onClick={checkLatest} disabled={busy}>Check Latest</button>
            <button className="ghost" onClick={() => act('validate')} disabled={busy}>
              {busy && busyAction === 'validate' ? 'Validating…' : 'Validate'}
            </button>
            <button className="ghost" onClick={() => act('health')} disabled={busy}>
              {busy && busyAction === 'health' ? 'Checking…' : 'Health Check'}
            </button>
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
