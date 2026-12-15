import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

interface Shot {
  path: string
  name: string
  size?: number | string
  modified?: string
  [k: string]: unknown
}

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value ?? '')
  }
}

function PreBlock({ value }: { value: unknown }) {
  return (
    <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 420, overflow: 'auto', marginTop: 10 }}>
      {typeof value === 'string' ? value : pretty(value)}
    </pre>
  )
}

// ---------------------------------------------------------------------------
// Updater: manual, confirmed updates (mirrors `enumerator update` CLI).
// ---------------------------------------------------------------------------
export function UpdaterScreen() {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [status, setStatus] = useState<RowData | null>(null)
  const [channel, setChannel] = useState('')
  const [repository, setRepository] = useState('')
  const [result, setResult] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setStatus(await guiGet('/gui/updater/status'))
    } catch {
      setStatus(null)
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load])

  const run = async (action: string) => {
    const body: Record<string, unknown> = {}
    if (channel.trim()) body.channel = channel.trim()
    if (repository.trim()) body.repository = repository.trim()
    if (action === 'apply' || action === 'rollback') {
      const label = action === 'apply' ? 'install this update' : 'roll back to the pre-update backup'
      if (!window.confirm(`Are you sure you want to ${label}? Enumerator will exit while files are replaced, then relaunch.`)) return
      body.confirm = true
    }
    setBusy(true)
    try {
      const r = await guiPost(`/gui/updater/${action}`, body)
      setResult(r)
      if (r?.status === 'ok') {
        notify('success', 'Updater', action === 'apply' ? 'Updater helper launched' : `Update ${action} accepted`)
      } else {
        notify('error', 'Updater', r?.error || `Update ${action} failed`)
      }
    } catch (e) {
      notify('error', 'Updater', (e as Error)?.message || 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const paths = status?.paths && typeof status.paths === 'object' ? Object.entries(status.paths as Record<string, unknown>).map(([k, v]) => ({ key: k, value: String(v) })) : []
  const upd = (status?.update && typeof status.update === 'object' ? status.update : {}) as Record<string, unknown>

  return (
    <div>
      <PageHeader
        title="Updater"
        description="Check for, download and install Enumerator releases. Installation always requires confirmation and relaunches the app."
        meta={<div>Current version: {String(status?.version ?? '…')}</div>}
      />
      <Panel title="Runtime">
        <DataTable
          columns={[{ key: 'key', label: 'Field' }, { key: 'value', label: 'Value' }]}
          data={[
            { key: 'Version', value: status?.version ?? '' },
            { key: 'Python', value: status?.python ?? '' },
            { key: 'Executable', value: status?.executable ?? '' },
            { key: 'Update channel', value: String(upd.channel ?? '') },
            { key: 'Repository', value: String(upd.repository ?? '') },
            { key: 'Updates enabled', value: upd.enabled == null ? '' : String(upd.enabled) },
            { key: 'Auto-check on start', value: upd.auto_check == null ? '' : String(upd.auto_check) },
            { key: 'Allow downgrade', value: upd.allow_downgrade == null ? '' : String(upd.allow_downgrade) }
          ]}
          loading={loading}
        />
        {paths.length > 0 && (
          <DataTable columns={[{ key: 'key', label: 'Path' }, { key: 'value', label: 'Location' }]} data={paths} />
        )}
      </Panel>

      <Panel title="Release Channel Overrides">
        <div className="formgrid">
          <label>Channel (optional)
            <input value={channel} onChange={(e) => setChannel(e.target.value)} placeholder="stable" />
          </label>
          <label>Repository owner/repo (optional)
            <input value={repository} onChange={(e) => setRepository(e.target.value)} placeholder="owner/repo" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={() => run('check')} disabled={busy}>Check for Updates</button>
          <button className="ghost" onClick={() => run('download')} disabled={busy}>Download &amp; Verify Only</button>
          <button className="ghost" onClick={() => run('apply')} disabled={busy}>Install Update</button>
          <button className="ghost" onClick={() => run('rollback')} disabled={busy}>Roll Back</button>
        </div>
      </Panel>

      {result != null && (
        <Panel title="Result">
          <PreBlock value={result} />
        </Panel>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Backup & Database Admin + config history.
// ---------------------------------------------------------------------------
export function BackupScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [health, setHealth] = useState<RowData | null>(null)
  const [backups, setBackups] = useState<RowData[]>([])
  const [versions, setVersions] = useState<RowData[]>([])
  const [label, setLabel] = useState('manual-backup')
  const [versionLabel, setVersionLabel] = useState('gui-snapshot')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/admin/db')
      setHealth(r?.health ?? null)
      setBackups(Array.isArray(r?.backups) ? r.backups : [])
      const v = await guiGet('/gui/config/versions')
      setVersions(Array.isArray(v?.versions) ? v.versions : [])
    } catch {
      setHealth(null)
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const act = async (fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(true)
    try {
      const r = (await fn()) as { status?: string; error?: string } | null
      if (r?.status === 'ok') {
        notify('success', 'Database Admin', okMsg)
        await load()
      } else {
        notify('error', 'Database Admin', r?.error || 'Operation failed')
      }
      return r
    } catch (e) {
      notify('error', 'Database Admin', (e as Error)?.message || 'Operation failed')
      return null
    } finally {
      setBusy(false)
    }
  }

  const restoreDb = (name: string) => {
    if (!window.confirm(`Restore database backup "${name}"? A pre-restore backup is taken first. The app may need to reconnect afterwards.`)) return
    act(() => guiPost('/gui/admin/restore', { backup: name, confirm: true }), `Restored ${name}`)
  }

  const restoreCfg = (name: string) => {
    if (!window.confirm(`Restore configuration version "${name}"? The current config is backed up first.`)) return
    act(() => guiPost('/gui/config/versions/restore', { name }), `Restored ${name}`)
  }

  return (
    <div>
      <PageHeader
        title="Backup & Database"
        description="Database health, verified backups, restore, vacuum and configuration history."
        meta={<div>Backups: {backups.length} · Config versions: {versions.length}</div>}
      />
      <Panel title="Database Health">
        <DataTable
          columns={[{ key: 'key', label: 'Field' }, { key: 'value', label: 'Value' }]}
          data={health ? Object.entries(health).map(([k, v]) => ({
            key: k,
            value: v && typeof v === 'object' ? pretty(v) : String(v ?? '')
          })) : []}
          loading={loading}
        />
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="ghost" onClick={() => act(() => guiPost('/gui/admin/vacuum', {}), 'Vacuum complete')} disabled={busy}>Vacuum</button>
        </div>
      </Panel>

      <Panel title="Create Backup">
        <div className="formgrid">
          <label>Label
            <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="manual-backup" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={() => act(() => guiPost('/gui/admin/backup', { label: label.trim() || 'backup' }), 'Backup created')} disabled={busy}>Create Backup</button>
        </div>
      </Panel>

      <div className="section-title">Database Backups</div>
      <DataTable
        columns={[
          { key: 'name', label: 'File' },
          { key: 'size', label: 'Size (bytes)' },
          { key: 'modified', label: 'Modified' },
          { key: 'actions', label: '' }
        ]}
        data={backups.map((b) => ({
          ...b,
          actions: <button className="ghost" onClick={() => restoreDb(String(b.name))} disabled={busy}>Restore</button>
        }))}
        loading={loading}
      />

      <Panel title="Configuration History">
        <div className="formgrid">
          <label>Snapshot label
            <input value={versionLabel} onChange={(e) => setVersionLabel(e.target.value)} placeholder="gui-snapshot" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="ghost" onClick={() => act(() => guiPost('/gui/config/versions', { label: versionLabel.trim() || 'gui-snapshot' }), 'Config snapshot saved')} disabled={busy}>Save Snapshot</button>
        </div>
      </Panel>
      <div className="section-title">Config Versions</div>
      <DataTable
        columns={[
          { key: 'name', label: 'Version' },
          { key: 'size', label: 'Size (bytes)' },
          { key: 'modified', label: 'Modified' },
          { key: 'actions', label: '' }
        ]}
        data={versions.map((v) => ({
          ...v,
          actions: <button className="ghost" onClick={() => restoreCfg(String(v.name))} disabled={busy}>Restore</button>
        }))}
        loading={loading}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Screenshot gallery.
// ---------------------------------------------------------------------------
export function ScreenshotsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet } = useApi()
  const [shots, setShots] = useState<Shot[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const r = await guiGet('/gui/screenshots')
      if (r?.status === 'ok') {
        setShots(Array.isArray(r.screenshots) ? r.screenshots : [])
      } else {
        setError(r?.error || 'Failed to load screenshots')
      }
    } catch (e) {
      setError((e as Error)?.message || 'Failed to load screenshots')
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const srcFor = (p: string) => `/api/gui/screenshots/file?path=${encodeURIComponent(p)}`

  return (
    <div>
      <PageHeader
        title="Screenshots"
        description="Browser automation captures stored under the configured screenshot and report directories."
        meta={<div>Captures: {shots.length}</div>}
      />
      {error && <Panel title="Error"><div role="alert">{error}</div></Panel>}
      {loading && <div>Loading screenshots…</div>}
      {!loading && !error && shots.length === 0 && (
        <Panel title="No Screenshots">
          <div>No captures found. Enable screenshots in Settings (browser.screenshot_dir) and run a browser scan.</div>
        </Panel>
      )}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
        {shots.map((s) => (
          <figure key={s.path} style={{ margin: 0, width: 220 }}>
            <a href={srcFor(s.path)} target="_blank" rel="noreferrer">
              <img src={srcFor(s.path)} alt={s.name} style={{ width: '100%', border: '1px solid var(--line)', background: '#fff' }} />
            </a>
            <figcaption style={{ fontSize: 11, wordBreak: 'break-all' }}>
              {s.name}<br />{s.size} bytes · {s.modified}
            </figcaption>
          </figure>
        ))}
      </div>
    </div>
  )
}
