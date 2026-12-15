import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value ?? '')
  }
}

type RowData = Record<string, unknown>

interface PresetRow {
  name: string
  modules: unknown
  [k: string]: unknown
}
// ---------------------------------------------------------------------------
export function CatalogScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [cards, setCards] = useState<RowData[]>([])
  const [presets, setPresets] = useState<PresetRow[]>([])
  const [filter, setFilter] = useState('')
  const [expanded, setExpanded] = useState<{ preset: string; modules: string[] } | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/catalog')
      setCards(Array.isArray(r?.cards) ? r.cards : [])
      setPresets(Array.isArray(r?.presets) ? r.presets : [])
    } catch {
      setCards([])
      setPresets([])
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const expandPreset = async (p: { name: string; modules: unknown }) => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/catalog/expand', { selected: p.modules })
      if (r?.status === 'ok') {
        setExpanded({ preset: p.name, modules: r.expanded })
      } else {
        notify('error', 'Catalog', r?.error || 'Expansion failed')
      }
    } catch (e) {
      notify('error', 'Catalog', (e as Error)?.message || 'Expansion failed')
    } finally {
      setBusy(false)
    }
  }

  const visible = cards.filter((c) =>
    !filter.trim() || String(c.name).toLowerCase().includes(filter.trim().toLowerCase()))

  return (
    <div>
      <PageHeader
        title="Module Catalog"
        description="Workflow modules, security checks and operator presets from the live registries."
        meta={<div>Modules: {cards.length} · Presets: {presets.length}</div>}
      />
      <div className="section-title">Presets</div>
      <DataTable
        columns={[
          { key: 'name', label: 'Preset' },
          { key: 'description', label: 'Description' },
          { key: 'modules', label: 'Modules' },
          { key: 'actions', label: '' }
        ]}
        data={presets.map((p) => ({
          ...p,
          modules: Array.isArray(p.modules) ? p.modules.join(', ') : p.modules,
          actions: <button className="ghost" onClick={() => expandPreset(p)} disabled={busy}>Expand</button>
        }))}
        loading={loading}
      />
      {expanded && (
        <Panel title={`Expanded: ${expanded.preset}`}>
          <div>{Array.isArray(expanded.modules) ? expanded.modules.join(' → ') : ''}</div>
        </Panel>
      )}
      <Panel title="Filter Modules">
        <div className="formgrid">
          <label>Contains
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="recon" />
          </label>
        </div>
      </Panel>
      <div className="section-title">All Modules</div>
      <DataTable
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'kind', label: 'Kind' },
          { key: 'description', label: 'Description' },
          { key: 'dependencies', label: 'Dependencies' }
        ]}
        data={visible.map((c) => ({
          ...c,
          dependencies: Array.isArray(c.dependencies) ? c.dependencies.join(', ') : c.dependencies
        }))}
        loading={loading}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// CLI reference: generated from the live Click command tree.
// ---------------------------------------------------------------------------
export function ReferenceScreen() {
  const { guiGet } = useApi()
  const [groups, setGroups] = useState<string[]>([])
  const [section, setSection] = useState('')
  const [entries, setEntries] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)

  const load = useCallback(async (sec: string) => {
    setLoading(true)
    try {
      const q = sec ? `?section=${encodeURIComponent(sec)}` : ''
      const r = await guiGet(`/gui/reference${q}`)
      setGroups(Array.isArray(r?.groups) ? r.groups : [])
      setEntries(Array.isArray(r?.entries) ? r.entries : [])
    } catch {
      setEntries([])
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load('') }, [load])

  return (
    <div>
      <PageHeader
        title="CLI Reference"
        description="Every Enumerator command, generated from the live command tree. Nothing here executes."
        meta={<div>Commands: {entries.length}</div>}
      />
      <Panel title="Section">
        <div className="formgrid">
          <label>Group
            <select value={section} onChange={(e) => { setSection(e.target.value); load(e.target.value) }}>
              <option value="">(all top-level groups)</option>
              {groups.map((g) => <option key={g} value={g}>{g}</option>)}
            </select>
          </label>
        </div>
      </Panel>
      <DataTable
        columns={[
          { key: 'path', label: 'Command' },
          { key: 'command', label: 'Usage' },
          { key: 'description', label: 'Description' }
        ]}
        data={entries}
        loading={loading}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Interactive console: allowlisted verbs over the real engines.
// ---------------------------------------------------------------------------
interface ConsoleTurn {
  line: string
  output: string
  error?: string
}

export function ConsoleScreen() {
  const { guiPost } = useApi()
  const { activeProgramId } = useAppStore()
  const { notify } = useNotifyStore()
  const [line, setLine] = useState('')
  const [turns, setTurns] = useState<ConsoleTurn[]>([])
  const [busy, setBusy] = useState(false)

  const exec = async (raw?: string) => {
    const cmd = (raw ?? line).trim()
    if (!cmd) return
    setBusy(true)
    try {
      const r = await guiPost('/gui/console/exec', { line: cmd, program_id: activeProgramId })
      if (r?.status === 'ok') {
        setTurns((t) => [...t, { line: cmd, output: String(r.output ?? '') }])
        setLine('')
      } else {
        setTurns((t) => [...t, { line: cmd, output: '', error: r?.error || 'Command failed' }])
      }
    } catch (e) {
      notify('error', 'Console', (e as Error)?.message || 'Command failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Console"
        description="Typed-command console over the same engines as the CLI REPL. Run module names (recon, crawl, …), run <preset>, modules a,b, resume <run-id>, roots, history, health, show <id>, reference."
        meta={<div>Turns: {turns.length}</div>}
      />
      <Panel title="Execute">
        <div className="formgrid">
          <label>Command
            <input value={line} onChange={(e) => setLine(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') exec() }}
              placeholder="history · recon · run quick · reference scan" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={() => exec()} disabled={busy}>Run</button>
          {['help', 'roots', 'health', 'history'].map((c) => (
            <button key={c} className="ghost" onClick={() => exec(c)} disabled={busy}>{c}</button>
          ))}
          <button className="ghost" onClick={() => setTurns([])} disabled={busy}>Clear</button>
        </div>
      </Panel>
      {turns.length === 0 && <div>No commands run yet this session.</div>}
      {turns.map((t, i) => (
        <Panel key={i} title={`$ ${t.line}`}>
          {t.error ? (
            <div role="alert">{t.error}</div>
          ) : (
            <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', margin: 0 }}>{t.output}</pre>
          )}
        </Panel>
      ))}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Run store browser.
// ---------------------------------------------------------------------------
export function RunStoreScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiDelete } = useApi()
  const { activeProgramId } = useAppStore()
  const { notify } = useNotifyStore()
  const [runs, setRuns] = useState<RowData[]>([])
  const [selected, setSelected] = useState<unknown>(null)
  const [pending, setPending] = useState<unknown[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const q = activeProgramId != null ? `?program_id=${activeProgramId}&limit=100` : '?limit=100'
      const r = await guiGet(`/gui/runs${q}`)
      setRuns(Array.isArray(r?.runs) ? r.runs : [])
    } catch {
      setRuns([])
    } finally {
      setLoading(false)
    }
  }, [guiGet, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const open = async (id: string) => {
    try {
      const r = await guiGet(`/gui/runs/${encodeURIComponent(id)}`)
      if (r?.status === 'ok') {
        setSelected(r.run)
        setPending(Array.isArray(r.pending) ? r.pending : [])
      } else {
        notify('error', 'Run Store', r?.error || 'Run not found')
      }
    } catch (e) {
      notify('error', 'Run Store', (e as Error)?.message || 'Failed to load run')
    }
  }

  const remove = async (id: string) => {
    if (!window.confirm(`Delete run record "${id}"?`)) return
    setBusy(true)
    try {
      const r = await guiDelete(`/gui/runs/${encodeURIComponent(id)}`)
      if (r?.status === 'ok') {
        notify('info', 'Run Store', `Deleted run ${id}`)
        setSelected(null)
        await load()
      } else {
        notify('error', 'Run Store', r?.error || 'Delete failed')
      }
    } catch (e) {
      notify('error', 'Run Store', (e as Error)?.message || 'Delete failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Run Store"
        description="Persistent operator run history with resume state (pending modules)."
        meta={<div>Runs: {runs.length}</div>}
      />
      <DataTable
        columns={[
          { key: 'id', label: 'Run ID' },
          { key: 'label', label: 'Label' },
          { key: 'root', label: 'Root' },
          { key: 'status', label: 'Status' },
          { key: 'started_at', label: 'Started' },
          { key: 'module_count', label: 'Modules' },
          { key: 'actions', label: '' }
        ]}
        data={runs.map((r) => ({
          id: r.id, label: r.label, root: r.root, status: r.status,
          started_at: r.started_at,
          module_count: Array.isArray(r.modules) ? r.modules.length : 0,
          actions: (
            <span>
              <button className="ghost" onClick={() => open(String(r.id))}>Open</button>{' '}
              <button className="ghost" onClick={() => remove(String(r.id))} disabled={busy}>Delete</button>
            </span>
          )
        }))}
        loading={loading}
        onRowClick={(row) => open(String(row.id))}
      />
      {selected != null && (
        <Panel title={`Run ${String((selected as RowData).id ?? '')}`}>
          <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 360, overflow: 'auto' }}>
            {pretty(selected)}
          </pre>
          <div>Pending modules: {pending.length ? pending.join(', ') : '(none)'}</div>
        </Panel>
      )}
    </div>
  )
}
