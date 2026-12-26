import { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

// Tier A screens (GUI-REFACTOR-SPEC S22). Every screen talks to the existing
// platform API through the cookie-authenticated /gui/platform/call bridge
// (or the dedicated /gui/audit, /gui/health, /gui/providers bridges), so the
// GUI and CLI share the same engines, database and results.

type RowData = Record<string, unknown>

function unwrap(res: unknown): unknown {
  if (res && typeof res === 'object' && 'result' in res) {
    return (res as { result?: unknown }).result ?? res
  }
  return res
}

function rowsOf(res: unknown, keys: string[] = []): RowData[] {
  const v = unwrap(res)
  if (Array.isArray(v)) return v.filter((r): r is RowData => !!r && typeof r === 'object')
  if (v && typeof v === 'object') {
    const rec = v as Record<string, unknown>
    for (const k of keys) if (Array.isArray(rec[k])) return rec[k] as RowData[]
    for (const val of Object.values(rec)) if (Array.isArray(val)) return val as RowData[]
  }
  return []
}

function colsOf(rows: RowData[]) {
  const seen: string[] = []
  for (const r of rows.slice(0, 20)) {
    for (const k of Object.keys(r)) {
      if (!seen.includes(k)) seen.push(k)
    }
  }
  return seen.slice(0, 8).map((k) => ({ key: k, label: k }))
}

function scalarEntries(v: unknown): Array<{ label: string; value: unknown }> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return []
  return Object.entries(v as Record<string, unknown>)
    .filter(([, val]) => val === null || typeof val !== 'object')
    .map(([k, val]) => ({ label: k, value: val }))
}

function ResultView({ data, loading, keys = [] }: { data: unknown; loading: boolean; keys?: string[] }) {
  const status = data && typeof data === 'object' ? (data as { status?: unknown }).status : undefined
  if (status === 'error') {
    return (
      <Panel title="Error">
        <div style={{ color: 'var(--danger, #c0392b)' }}>{String((data as { error?: unknown }).error || 'request failed')}</div>
      </Panel>
    )
  }
  const rows = rowsOf(data, keys)
  if (rows.length > 0) {
    const isHttpObs = keys.includes("observations")
    return <DataTable columns={colsOf(rows)} data={rows} loading={loading} copyAsCurl={isHttpObs} />
  }
  const v = unwrap(data)
  const scalars = scalarEntries(v)
  if (scalars.length > 0) {
    return (
      <Panel title="Detail">
        <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]} data={scalars} loading={loading} />
      </Panel>
    )
  }
  if (loading) return <DataTable columns={[]} data={[]} loading={true} />
  if (v === null || v === undefined) return <DataTable columns={[]} data={[]} loading={false} />
  return (
    <Panel title="Result">
      <pre style={{ margin: 0, whiteSpace: 'pre-wrap', maxHeight: 520, overflow: 'auto' }}>{JSON.stringify(v, null, 2)}</pre>
    </Panel>
  )
}

function TabRow({ tabs, active, onPick, groups }: { tabs: Array<{ id: string; label: string }>; active: string; onPick: (id: string) => void; groups?: Array<{ label: string; ids: string[] }> }) {
  if (groups?.length) {
    const resolved = groups.map((g) => ({
      ...g,
      tabs: g.ids.flatMap((id) => {
        const t = tabs.find((x) => x.id === id)
        return t ? [t] : []
      }),
    }))
    const activeGroup = resolved.find((g) => g.tabs.some((t) => t.id === active)) ?? resolved[0]
    return (
      <div style={{ marginBottom: 10, display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
          <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Group</span>
          <select
            value={activeGroup.label}
            aria-label="Tab group selector"
            onChange={(e) => {
              const g = resolved.find((x) => x.label === e.target.value)
              if (g?.tabs[0]) onPick(g.tabs[0].id)
            }}
            style={{ minWidth: 160 }}
          >
            {resolved.map((g) => (
              <option key={g.label} value={g.label}>
                {g.label} ({g.tabs.length})
              </option>
            ))}
          </select>
        </label>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
          <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Tab</span>
          <select
            value={active}
            aria-label="Tab selector"
            onChange={(e) => onPick(e.target.value)}
            style={{ minWidth: 200 }}
          >
            {activeGroup.tabs.map((t) => (
              <option key={t.id} value={t.id}>{t.label}</option>
            ))}
          </select>
        </label>
      </div>
    )
  }
  return (
    <div style={{ marginBottom: 10 }}>
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--muted)' }}>
        <span style={{ textTransform: 'uppercase', letterSpacing: '.4px', fontSize: 10 }}>Tab</span>
        <select
          value={active}
          aria-label="Tab selector"
          onChange={(e) => onPick(e.target.value)}
          style={{ minWidth: 220 }}
        >
          {tabs.map((t) => (
            <option key={t.id} value={t.id}>{t.label}</option>
          ))}
        </select>
      </label>
    </div>
  )
}

function useProgram() {
  return useAppStore((s) => s.activeProgramId)
}

// ---------------------------------------------------------------------------
// Intelligence
// ---------------------------------------------------------------------------
const INTEL_TABS: Array<{ id: string; label: string; path: string; keys: string[] }> = [
  { id: 'summary', label: 'Summary', path: '/intelligence/summary', keys: [] },
  { id: 'understand', label: 'Understand', path: '/intelligence/understand', keys: [] },
  { id: 'ask', label: 'Ask', path: '/intelligence/ask', keys: [] },
  { id: 'hypotheses', label: 'Hypotheses', path: '/intelligence/hypotheses', keys: ['hypotheses'] },
  { id: 'deep', label: 'Deep Assessment', path: '/intelligence/deep-assessment', keys: ['boundary_rows', 'hypotheses_detail', 'flows_detail', 'top_boundaries'] },
  { id: 'source', label: 'Source Assessment', path: '/intelligence/source-assessment', keys: ['source_sinks', 'hypotheses_detail', 'top_sinks'] },
  { id: 'priorities', label: 'Priorities', path: '/intelligence/priorities', keys: ['priorities'] },
  { id: 'entities', label: 'Entities', path: '/intelligence/entities', keys: ['entities'] },
  { id: 'correlations', label: 'Correlations', path: '/intelligence/correlations', keys: ['groups', 'correlations'] },
  { id: 'reasoning', label: 'Reasoning', path: '/intelligence/reasoning', keys: ['reasoning'] },
  { id: 'notes', label: 'Notes', path: '/intelligence/notes', keys: ['notes'] },
  { id: 'pipelines', label: 'Pipelines', path: '/intelligence/pipelines', keys: ['pipelines'] },
  { id: 'events', label: 'Events', path: '/intelligence/events', keys: ['events'] },
  { id: 'snapshots', label: 'Snapshots', path: '/intelligence/snapshots', keys: ['snapshots'] },
  { id: 'scores', label: 'Scores', path: '/intelligence/score/assets', keys: ['scores'] },
  { id: 'records', label: 'Records', path: '/intelligence/records', keys: ['records'] },
  { id: 'evidence', label: 'Evidence', path: '/intelligence/evidence', keys: ['evidence'] },
  { id: 'graph', label: 'Graph', path: '/intelligence/graph', keys: [] },
  { id: 'report', label: 'Report', path: '/intelligence/report', keys: [] },
]

const INTEL_GROUPS: Array<{ label: string; ids: string[] }> = [
  { label: 'Overview', ids: ['summary', 'understand', 'ask'] },
  { label: 'Analysis', ids: ['hypotheses', 'deep', 'source', 'priorities', 'entities', 'correlations', 'reasoning'] },
  { label: 'Records', ids: ['notes', 'pipelines', 'events', 'snapshots', 'scores', 'records', 'evidence'] },
  { label: 'Output', ids: ['graph', 'report'] },
]

export function IntelligenceScreen({ subtabId, refreshKey = 0 }: { subtabId?: string; refreshKey?: number }) {
  const pid = useProgram()
  const { platformCall } = useApi()
  const { notify } = useNotifyStore()
  const navigate = useNavigate()
  const initial = INTEL_TABS.some((t) => t.id === subtabId) ? (subtabId as string) : 'summary'
  const [tab, setTab] = useState(initial)
  const [data, setData] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [detailed, setDetailed] = useState(false)
  const [question, setQuestion] = useState('')
  const [noteTitle, setNoteTitle] = useState('')
  const [noteContent, setNoteContent] = useState('')
  const [findingId, setFindingId] = useState('')
  const [reasonType, setReasonType] = useState('note')
  const [hypothesis, setHypothesis] = useState('')
  const [confidence, setConfidence] = useState('50')
  const [snapLabel, setSnapLabel] = useState('')
  const [snapDesc, setSnapDesc] = useState('')
  const [diffId, setDiffId] = useState('')
  const [pipeName, setPipeName] = useState('')
  const [pipeStages, setPipeStages] = useState('')
  const [pipeId, setPipeId] = useState('')
  const [sourcePath, setSourcePath] = useState('')

  const cfg = INTEL_TABS.find((t) => t.id === tab) || INTEL_TABS[0]

  const load = useCallback(async () => {
    if (pid == null || tab === 'ask') return
    setLoading(true)
    try {
      const path = tab === 'graph' && detailed ? '/intelligence/graph/detailed' : cfg.path
      setData(await platformCall('GET', path, { query: { program_id: pid } }))
    } catch (e) {
      setData({ status: 'error', error: (e as Error)?.message || 'backend unreachable' })
    } finally {
      setLoading(false)
    }
  }, [pid, tab, cfg.path, detailed, platformCall])

  useEffect(() => { load() }, [load, refreshKey])

  // Follow URL changes (back/forward, restored navigation memory).
  useEffect(() => {
    if (subtabId && INTEL_TABS.some((t) => t.id === subtabId)) setTab(subtabId)
  }, [subtabId])

  const pick = (id: string) => { setTab(id); setData(null); navigate(`/intelligence/intelligence/${id}`) }

  const act = async (label: string, fn: () => Promise<unknown>, reload = true) => {
    setBusy(true)
    try {
      const r = (await fn()) as { status?: string; error?: string } | null
      if (r?.status === 'error') notify('error', label, r.error || 'Failed')
      else { notify('success', label, 'Done'); if (reload) await load() }
      return r
    } catch (e) {
      notify('error', label, (e as Error)?.message || 'Failed')
    } finally { setBusy(false) }
  }

  const download = () => {
    const blob = new Blob([JSON.stringify(unwrap(data), null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = `intelligence-${tab}.json`; a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div>
      <PageHeader title="Intelligence" description="Program understanding, scoring, correlations, reasoning and research notes — computed by the same engine the CLI uses."
        meta={<div>Program: {pid ?? '—'}</div>} />
      <TabRow tabs={INTEL_TABS} active={tab} onPick={pick} groups={INTEL_GROUPS} />

      {tab === 'ask' && (
        <Panel title="Ask a research question">
          <input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="What is this program's attack surface?"
            style={{ width: '100%' }} onKeyDown={(e) => { if (e.key === 'Enter') act('Ask', async () => { const r = await platformCall('POST', '/intelligence/ask', { query: { program_id: pid, question } }); setData(r); return r }, false) }} />
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !question.trim()}
              onClick={() => act('Ask', async () => { const r = await platformCall('POST', '/intelligence/ask', { query: { program_id: pid, question } }); setData(r); return r }, false)}>Ask</button>
          </div>
        </Panel>
      )}

      {tab === 'notes' && (
        <Panel title="Add note">
          <div className="formgrid">
            <label>Title<input value={noteTitle} onChange={(e) => setNoteTitle(e.target.value)} /></label>
            <label>Content<textarea value={noteContent} onChange={(e) => setNoteContent(e.target.value)} rows={3} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !noteTitle.trim()}
              onClick={() => act('Add Note', () => platformCall('POST', '/intelligence/notes', { query: { program_id: pid, title: noteTitle, content: noteContent } }))}>Add Note</button>
          </div>
        </Panel>
      )}

      {tab === 'deep' && (
        <Panel title="Trust-boundary &amp; application-flow assessment">
          <p>Offline reasoning over stored endpoint profiles: client-unverified control values, opaque client state, canonicalisation hazards and inferred workflow-skip candidates. Running it persists hypotheses, boundary decisions and profile annotations.</p>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || pid == null}
              onClick={() => act('Run Deep Assessment', () => platformCall('POST', '/intelligence/deep-assessment', { query: { program_id: pid } }))}>Run Deep Assessment</button>
          </div>
        </Panel>
      )}

      {tab === 'source' && (
        <Panel title="Source-code-assisted assessment">
          <p>Static analysis of a server-local source tree: user-input taint flow to SQL/command/file/redirect/XSS/SSRF sinks (Python AST + multi-language heuristics, optional Semgrep). Correlated sinks persist as planner hypotheses; validation stays with the authorized executor engines. Stored sinks from previous runs are shown below even with no path set.</p>
          <div className="formgrid">
            <label>Source path (server-local)<input value={sourcePath} onChange={(e) => setSourcePath(e.target.value)} placeholder="C:\\path\\to\\app-src" /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || pid == null || !sourcePath.trim()}
              onClick={() => act('Run Source Assessment', () => platformCall('POST', '/intelligence/source-assessment', { query: { program_id: pid, path: sourcePath.trim() } }))}>Run Source Assessment</button>
          </div>
        </Panel>
      )}

      {tab === 'reasoning' && (
        <Panel title="Add reasoning record">
          <div className="formgrid">
            <label>Finding ID<input value={findingId} onChange={(e) => setFindingId(e.target.value)} placeholder="12" /></label>
            <label>Type<input value={reasonType} onChange={(e) => setReasonType(e.target.value)} /></label>
            <label>Confidence<input value={confidence} onChange={(e) => setConfidence(e.target.value)} /></label>
            <label>Hypothesis<textarea value={hypothesis} onChange={(e) => setHypothesis(e.target.value)} rows={2} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !findingId.trim() || !hypothesis.trim()}
              onClick={() => act('Add Reasoning', () => platformCall('POST', '/intelligence/reasoning', { query: { program_id: pid, finding_id: Number(findingId), reasoning_type: reasonType, hypothesis, confidence: Number(confidence || 50) } }))}>Add Reasoning</button>
          </div>
        </Panel>
      )}

      {tab === 'correlations' && (
        <Panel title="Correlate finding">
          <div className="formgrid">
            <label>Finding ID<input value={findingId} onChange={(e) => setFindingId(e.target.value)} placeholder="12" /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !findingId.trim()}
              onClick={() => act('Correlate', () => platformCall('POST', '/intelligence/correlate', { query: { program_id: pid, finding_id: Number(findingId) } }))}>Run Correlation</button>
          </div>
        </Panel>
      )}

      {tab === 'entities' && (
        <Panel title="Entity resolution">
          <div className="rowfoot">
            <button className="primary" disabled={busy} onClick={() => act('Resolve Entities', () => platformCall('POST', '/intelligence/entities/resolve', { query: { program_id: pid } }))}>Resolve All Entities</button>
          </div>
        </Panel>
      )}

      {tab === 'snapshots' && (
        <Panel title="Snapshots">
          <div className="formgrid">
            <label>Label<input value={snapLabel} onChange={(e) => setSnapLabel(e.target.value)} placeholder="baseline" /></label>
            <label>Description<input value={snapDesc} onChange={(e) => setSnapDesc(e.target.value)} /></label>
            <label>Diff snapshot ID<input value={diffId} onChange={(e) => setDiffId(e.target.value)} placeholder="1" /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8 }}>
            <button className="primary" disabled={busy || !snapLabel.trim()}
              onClick={() => act('Create Snapshot', () => platformCall('POST', '/intelligence/snapshot', { query: { program_id: pid, label: snapLabel, description: snapDesc } }))}>Create Snapshot</button>
            <button className="ghost" disabled={busy || !diffId.trim()}
              onClick={() => act('Snapshot Diff', async () => { const r = await platformCall('GET', `/intelligence/snapshots/${diffId}/diff`, { query: { program_id: pid } }); setData(r); return r }, false)}>Show Diff</button>
          </div>
        </Panel>
      )}

      {tab === 'pipelines' && (
        <Panel title="Pipelines">
          <div className="formgrid">
            <label>Name<input value={pipeName} onChange={(e) => setPipeName(e.target.value)} /></label>
            <label>Stages (comma separated)<input value={pipeStages} onChange={(e) => setPipeStages(e.target.value)} placeholder="recon,score" /></label>
            <label>Pipeline ID<input value={pipeId} onChange={(e) => setPipeId(e.target.value)} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button className="primary" disabled={busy || !pipeName.trim()}
              onClick={() => act('Create Pipeline', () => platformCall('POST', '/intelligence/pipelines', { query: { program_id: pid, name: pipeName, stages: pipeStages.split(',').map((s) => s.trim()).filter(Boolean) } }))}>Create Pipeline</button>
            {['run', 'pause', 'resume'].map((a) => (
              <button key={a} className="ghost" disabled={busy || !pipeId.trim()}
                onClick={() => act(`${a} Pipeline`, () => platformCall('POST', `/intelligence/pipelines/${pipeId}/${a}`, { query: { program_id: pid } }))}>{a === 'run' ? 'Run' : a === 'pause' ? 'Pause' : 'Resume'}</button>
            ))}
          </div>
        </Panel>
      )}

      {tab === 'graph' && (
        <Panel title="Graph view">
          <div className="rowfoot" style={{ display: 'flex', gap: 8 }}>
            <button className={detailed ? 'primary' : 'ghost'} onClick={() => setDetailed(!detailed)}>{detailed ? 'Detailed graph' : 'Simple graph'}</button>
          </div>
        </Panel>
      )}

      {tab === 'report' && data != null && typeof data === 'object' && (data as { status?: unknown }).status !== 'error' && (
        <div className="rowfoot" style={{ marginBottom: 10 }}>
          <button className="ghost" onClick={download}>Download JSON</button>
        </div>
      )}

      {tab !== 'ask' && <ResultView data={data} loading={loading} keys={cfg.keys} />}
      {tab === 'ask' && data != null && <ResultView data={data} loading={loading} keys={[]} />}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Audit / Health / Providers
// ---------------------------------------------------------------------------
export function AuditScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet } = useApi()
  const [security, setSecurity] = useState(false)
  const [data, setData] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { setData(await guiGet(`/gui/audit?security=${security ? 1 : 0}&limit=500`)) }
    catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'backend unreachable' }) }
    finally { setLoading(false) }
  }, [guiGet, security])

  useEffect(() => { load() }, [load, refreshKey])

  return (
    <div>
      <PageHeader title="Audit Log" description="Immutable audit trail. Toggle to the security-event stream (auth failures, key use, permission denials)."
        meta={<div>{security ? 'Security events' : 'Audit entries'}</div>} />
      <Panel title="Stream">
        <div className="rowfoot" style={{ display: 'flex', gap: 8 }}>
          <button className={!security ? 'primary' : 'ghost'} onClick={() => setSecurity(false)}>Audit Trail</button>
          <button className={security ? 'primary' : 'ghost'} onClick={() => setSecurity(true)}>Security Events</button>
        </div>
      </Panel>
      <ResultView data={data} loading={loading} keys={['audit', 'events', 'entries', 'security_events', 'logs']} />
    </div>
  )
}

export function HealthScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet } = useApi()
  const [data, setData] = useState<unknown>(null)
  const [severity, setSeverity] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { setData(await guiGet('/gui/health')) } catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'unreachable' }) }
    try { setSeverity(await guiGet('/gui/severity')) } catch { setSeverity(null) }
    setLoading(false)
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const healthData = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>
  const health = healthData.health ?? {}
  const version = healthData.version ?? {}
  const queue = healthData.queue_stats ?? {}
  const tasks = healthData.tasks ?? {}
  const workers = Array.isArray(healthData.workers) ? (healthData.workers as RowData[]) : []
  const sev = unwrap(severity)
  const sevRows = Array.isArray(sev) ? (sev as RowData[]) : (sev && typeof sev === 'object'
    ? Object.entries(sev as Record<string, unknown>).filter(([, v]) => typeof v !== 'object').map(([k, v]) => ({ severity: k, count: v })) : [])

  return (
    <div>
      <PageHeader title="System Health" description="Database health, task queue, workers, version and severity distribution — live from the shared database." />
      {healthData.status === 'error' ? (
        <Panel title="Error"><div style={{ color: 'var(--danger, #c0392b)' }}>{String(healthData.error)}</div></Panel>
      ) : (
        <>
          <Panel title="Database Health">
            <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]}
              data={scalarEntries(health)} loading={loading} />
          </Panel>
          <Panel title="Version">
            <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]}
              data={scalarEntries(version)} loading={loading} />
          </Panel>
          <Panel title="Queue Stats">
            <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]}
              data={scalarEntries(queue)} loading={loading} />
          </Panel>
          <Panel title="Task Stats">
            <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]}
              data={scalarEntries(tasks)} loading={loading} />
          </Panel>
          <Panel title={`Workers (${workers.length})`}>
            <DataTable columns={colsOf(workers.length ? workers : [{ id: '', status: '' }])} data={workers} loading={loading} />
          </Panel>
          {sevRows.length > 0 && (
            <Panel title="Severity Distribution">
              <DataTable columns={[{ key: 'severity', label: 'Severity' }, { key: 'count', label: 'Count' }]} data={sevRows} loading={false} />
            </Panel>
          )}
        </>
      )}
    </div>
  )
}

export function ProvidersScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet } = useApi()
  const [data, setData] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { setData(await guiGet('/gui/providers')) }
    catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'unreachable' }) }
    finally { setLoading(false) }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])
  return (
    <div>
      <PageHeader title="Providers" description="Recon provider distribution across stored assets." />
      <ResultView data={data} loading={loading} keys={['providers', 'distribution']} />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Browser runs / HTTP observations
// ---------------------------------------------------------------------------
export function BrowserRunsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const pid = useProgram()
  const { platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [data, setData] = useState<unknown>(null)
  const [runResult, setRunResult] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [workflowId, setWorkflowId] = useState('')
  const [steps, setSteps] = useState('[]')
  const [sessionId, setSessionId] = useState('')
  const [secrets, setSecrets] = useState('{}')

  const load = useCallback(async () => {
    if (pid == null) return
    setLoading(true)
    try { setData(await platformCall('GET', '/browser/runs', { query: { program_id: pid } })) }
    catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'unreachable' }) }
    finally { setLoading(false) }
  }, [pid, platformCall])

  useEffect(() => { load() }, [load, refreshKey])

  const parseJson = (s: string, fallback: unknown): unknown => { try { return JSON.parse(s) } catch { return fallback } }

  const run = async () => {
    setBusy(true)
    try {
      const r = await platformCall('POST', '/browser/run', {
        body: {
          program_id: pid, workflow_id: workflowId.trim() || null,
          steps: parseJson(steps, []), session_id: sessionId.trim() || null,
          secrets: parseJson(secrets, {})
        }
      })
      setRunResult(r)
      if (r?.status === 'error') notify('error', 'Browser Run', r.error || 'Failed')
      else notify('success', 'Browser Run', 'Run submitted')
      await load()
    } catch (e) { notify('error', 'Browser Run', (e as Error)?.message || 'Failed') }
    finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader title="Browser Runs" description="Playwright browser automation runs (shared with the CLI browser engine)." />
      <Panel title="Run workflow">
        <div className="formgrid">
          <label>Workflow ID<input value={workflowId} onChange={(e) => setWorkflowId(e.target.value)} placeholder="login-flow" /></label>
          <label>Session ID (optional)<input value={sessionId} onChange={(e) => setSessionId(e.target.value)} /></label>
          <label>Steps (JSON)<textarea value={steps} onChange={(e) => setSteps(e.target.value)} rows={4} /></label>
          <label>Secrets (JSON)<textarea value={secrets} onChange={(e) => setSecrets(e.target.value)} rows={2} /></label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" disabled={busy} onClick={run}>Run Browser Workflow</button>
        </div>
      </Panel>
      {runResult != null && <ResultView data={runResult} loading={false} keys={[]} />}
      <div className="section-title">Previous runs</div>
      <ResultView data={data} loading={loading} keys={['runs']} />
    </div>
  )
}

export function HttpObsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const pid = useProgram()
  const { platformCall } = useApi()
  const { notify } = useNotifyStore()
  const [data, setData] = useState<unknown>(null)
  const [result, setResult] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [jobId, setJobId] = useState('')
  const [limit, setLimit] = useState('500')

  const load = useCallback(async () => {
    if (pid == null) return
    setLoading(true)
    try { setData(await platformCall('GET', '/http/observations', { query: { program_id: pid, limit: 500 } })) }
    catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'unreachable' }) }
    finally { setLoading(false) }
  }, [pid, platformCall])

  useEffect(() => { load() }, [load, refreshKey])

  const analyze = async () => {
    setBusy(true)
    try {
      const r = await platformCall('POST', '/http/analyze', { body: { program_id: pid, job_id: Number(jobId), limit: Number(limit || 500) } })
      setResult(r)
      if (r?.status === 'error') notify('error', 'Analyze', r.error || 'Failed')
      else notify('success', 'Analyze', 'Analysis complete')
      await load()
    } catch (e) { notify('error', 'Analyze', (e as Error)?.message || 'Failed') }
    finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader title="HTTP Observations" description="Stored HTTP observations and on-demand re-analysis jobs." />
      <Panel title="Re-analyze crawl job">
        <div className="formgrid">
          <label>Job ID<input value={jobId} onChange={(e) => setJobId(e.target.value)} placeholder="1" /></label>
          <label>Limit<input value={limit} onChange={(e) => setLimit(e.target.value)} /></label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" disabled={busy || !jobId.trim()} onClick={analyze}>Run Analysis</button>
        </div>
      </Panel>
      {result != null && <ResultView data={result} loading={false} keys={[]} />}
      <div className="section-title">Observations</div>
      <ResultView data={data} loading={loading} keys={['observations']} />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Auth deep-dive
// ---------------------------------------------------------------------------
const AUTH_TABS = [
  { id: 'profiles', label: 'Auth Profiles' },
  { id: 'sessions', label: 'Sessions' },
  { id: 'flows', label: 'Auth Flows' },
  { id: 'test-login', label: 'Test Login' },
  { id: 'jwt', label: 'JWT Analyze' },
  { id: 'analyze', label: 'Analyze Flow' },
]

export function AuthDeepScreen({ subtabId, refreshKey = 0 }: { subtabId?: string; refreshKey?: number }) {
  const pid = useProgram()
  const { platformCall } = useApi()
  const { notify } = useNotifyStore()
  const navigate = useNavigate()
  const initial = AUTH_TABS.some((t) => t.id === subtabId) ? (subtabId as string) : 'profiles'
  const [tab, setTab] = useState(initial)
  const [data, setData] = useState<unknown>(null)
  const [result, setResult] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [profName, setProfName] = useState('')
  const [authType, setAuthType] = useState('bearer')
  const [credentials, setCredentials] = useState('{}')
  const [profileId, setProfileId] = useState('')
  const [loginUrl, setLoginUrl] = useState('')
  const [sessionId, setSessionId] = useState('')
  const [token, setToken] = useState('')
  const [secret, setSecret] = useState('')
  const [flowId, setFlowId] = useState('')
  const [flowJson, setFlowJson] = useState('')

  const load = useCallback(async () => {
    if (pid == null) return
    setLoading(true)
    try {
      if (tab === 'profiles') setData(await platformCall('GET', '/auth/profiles', { query: { program_id: pid } }))
      else if (tab === 'sessions') setData(await platformCall('GET', '/auth/sessions', { query: { program_id: pid } }))
      else if (tab === 'flows') setData(await platformCall('GET', '/auth/flows', { query: { program_id: pid } }))
      else setData(null)
    } catch (e) { setData({ status: 'error', error: (e as Error)?.message || 'unreachable' }) }
    finally { setLoading(false) }
  }, [pid, tab, platformCall])

  useEffect(() => { load() }, [load, refreshKey])

  // Follow URL changes (back/forward, restored navigation memory).
  useEffect(() => {
    if (subtabId && AUTH_TABS.some((t) => t.id === subtabId)) setTab(subtabId)
  }, [subtabId])

  const pick = (id: string) => { setTab(id); setData(null); setResult(null); navigate(`/security/auth-deep/${id}`) }

  const act = async (label: string, fn: () => Promise<unknown>, reload = true) => {
    setBusy(true)
    try {
      const r = (await fn()) as { status?: string; error?: string } | null
      setResult(r)
      if (r?.status === 'error') notify('error', label, r.error || 'Failed')
      else { notify('success', label, 'Done'); if (reload) await load() }
      return r
    } catch (e) { notify('error', label, (e as Error)?.message || 'Failed') }
    finally { setBusy(false) }
  }

  const parseJson = (s: string, fallback: unknown): unknown => { try { return JSON.parse(s) } catch { return fallback } }
  const keys = tab === 'profiles' ? ['profiles'] : tab === 'sessions' ? ['sessions'] : ['flows']

  return (
    <div>
      <PageHeader title="Authentication Deep-Dive" description="Auth profiles, sessions, flows, test-login and JWT analysis — the same stores the CLI auth commands use." />
      <TabRow tabs={AUTH_TABS} active={tab} onPick={pick} />

      {tab === 'profiles' && (
        <Panel title="Create profile">
          <div className="formgrid">
            <label>Name<input value={profName} onChange={(e) => setProfName(e.target.value)} /></label>
            <label>Auth type<input value={authType} onChange={(e) => setAuthType(e.target.value)} placeholder="bearer | basic | cookie" /></label>
            <label>Credentials (JSON)<textarea value={credentials} onChange={(e) => setCredentials(e.target.value)} rows={3} /></label>
            <label>Delete profile ID<input value={profileId} onChange={(e) => setProfileId(e.target.value)} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8 }}>
            <button className="primary" disabled={busy || !profName.trim()}
              onClick={() => act('Create Profile', () => platformCall('POST', '/auth/profiles', { query: { program_id: pid }, body: { name: profName, auth_type: authType, credentials: parseJson(credentials, {}) } }))}>Create Profile</button>
            <button className="ghost" disabled={busy || !profileId.trim()}
              onClick={() => act('Delete Profile', () => platformCall('DELETE', `/auth/profiles/${profileId}`, { query: { program_id: pid } }))}>Delete Profile</button>
          </div>
        </Panel>
      )}

      {tab === 'sessions' && (
        <Panel title="Session actions">
          <div className="formgrid">
            <label>Session ID<input value={sessionId} onChange={(e) => setSessionId(e.target.value)} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10, display: 'flex', gap: 8 }}>
            <button className="primary" disabled={busy || !sessionId.trim()}
              onClick={() => act('Refresh Session', () => platformCall('POST', `/auth/sessions/${sessionId}/refresh`, { query: { program_id: pid } }))}>Refresh</button>
            <button className="ghost" disabled={busy || !sessionId.trim()}
              onClick={() => act('Verify Session', () => platformCall('POST', `/auth/sessions/${sessionId}/verify`, { query: { program_id: pid } }))}>Verify</button>
          </div>
        </Panel>
      )}

      {tab === 'test-login' && (
        <Panel title="Test login">
          <div className="formgrid">
            <label>Profile ID<input value={profileId} onChange={(e) => setProfileId(e.target.value)} /></label>
            <label>Login URL<input value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} placeholder="https://example.com/login" /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !profileId.trim() || !loginUrl.trim()}
              onClick={() => act('Test Login', () => platformCall('POST', '/auth/test-login', { query: { program_id: pid, profile_id: Number(profileId), url: loginUrl } }), false)}>Run Test Login</button>
          </div>
        </Panel>
      )}

      {tab === 'jwt' && (
        <Panel title="Analyze JWT">
          <div className="formgrid">
            <label>Token<textarea value={token} onChange={(e) => setToken(e.target.value)} rows={3} /></label>
            <label>Secret (optional)<input value={secret} onChange={(e) => setSecret(e.target.value)} /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || !token.trim()}
              onClick={() => act('Analyze JWT', () => platformCall('POST', '/auth/jwt', { body: { program_id: pid, token: token.trim(), secret: secret || undefined } }), false)}>Analyze JWT</button>
          </div>
        </Panel>
      )}

      {tab === 'analyze' && (
        <Panel title="Analyze auth flow">
          <div className="formgrid">
            <label>Flow ID<input value={flowId} onChange={(e) => setFlowId(e.target.value)} /></label>
            <label>Flow JSON (optional)<textarea value={flowJson} onChange={(e) => setFlowJson(e.target.value)} rows={4} placeholder='{"kind":"login","url":"https://…","steps":[]}' /></label>
          </div>
          <div className="rowfoot" style={{ marginTop: 10 }}>
            <button className="primary" disabled={busy || (!flowId.trim() && !flowJson.trim())}
              onClick={() => act('Analyze Flow', () => platformCall('POST', '/auth/analyze', {
                body: flowJson.trim()
                  ? { program_id: pid, flow: parseJson(flowJson, {}) }
                  : { program_id: pid, flow_id: Number(flowId) }
              }), false)}>Analyze</button>
          </div>
        </Panel>
      )}

      {result != null && <ResultView data={result} loading={false} keys={[]} />}
      {(tab === 'profiles' || tab === 'sessions' || tab === 'flows') && (
        <ResultView data={data} loading={loading} keys={keys} />
      )}
    </div>
  )
}
