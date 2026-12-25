import { Fragment, useCallback, useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

function unwrap(res: unknown): Record<string, unknown> {
  const r = (res ?? {}) as Record<string, unknown>
  const body = r.result
  return body && typeof body === 'object' ? (body as Record<string, unknown>) : r
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {}
}

const STANDARD_WORKFLOW = {
  workflow_id: 'standard-scan',
  name: 'Standard Scan Workflow',
  description: 'Recon -> HTTP probe -> Reporting pipeline template',
  nodes: [
    { node_id: 'recon', name: 'Reconnaissance', task_type: 'gui.module.recon', task_name: 'gui.module.recon' },
    { node_id: 'http', name: 'HTTP Probe', task_type: 'gui.module.recon', task_name: 'gui.module.recon', depends_on: ['recon'] },
    { node_id: 'report', name: 'Reporting', task_type: 'gui.module.reports', task_name: 'gui.module.reports', depends_on: ['http'] },
  ],
}

export function WorkflowsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { platformCall } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const { notify } = useNotifyStore()
  const [status, setStatus] = useState<Record<string, unknown>>({})
  const [stats, setStats] = useState<Record<string, unknown>>({})
  const [workflows, setWorkflows] = useState<RowData[]>([])
  const [events, setEvents] = useState<RowData[]>([])
  const [graphStats, setGraphStats] = useState<Record<string, unknown>>({})
  const [attackPaths, setAttackPaths] = useState<RowData[]>([])
  const [selectedWorkflow, setSelectedWorkflow] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const loadGraph = useCallback(async (rebuild = false) => {
    try {
      const query: Record<string, unknown> = {}
      if (activeProgramId != null) query.program_id = activeProgramId
      if (rebuild) query.rebuild = true
      const r = await platformCall('GET', '/platform/attack-surface/graph', { query })
      const body = unwrap(r)
      setGraphStats(asRecord(body.stats))
      setAttackPaths(Array.isArray(body.attack_paths) ? (body.attack_paths as RowData[]) : [])
    } catch {
      setGraphStats({})
      setAttackPaths([])
    }
  }, [platformCall, activeProgramId])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [statusRes, eventsRes] = await Promise.all([
        platformCall('GET', '/platform/workflow/status'),
        platformCall('GET', '/platform/event-bus/history', { query: { limit: 25 } }),
        loadGraph(false),
      ])
      const body = unwrap(statusRes)
      setStatus(body)
      setStats(asRecord(body.stats))
      const wfs = Array.isArray(body.workflows) ? (body.workflows as RowData[]) : []
      setWorkflows(wfs)
      setSelectedWorkflow((prev) => {
        if (prev && wfs.some((w) => String(w.workflow_id) === prev)) return prev
        return wfs.length ? String(wfs[0].workflow_id) : ''
      })
      const eventsBody = unwrap(eventsRes)
      const history = Array.isArray(eventsBody.history) ? (eventsBody.history as RowData[]) : []
      setEvents(history.slice().reverse())
    } catch {
      setWorkflows([])
      setEvents([])
    } finally {
      setLoading(false)
    }
  }, [platformCall, loadGraph])

  useEffect(() => { load() }, [load, refreshKey])

  const loadStandardWorkflow = async () => {
    setBusy(true)
    try {
      const r = await platformCall('POST', '/platform/workflows/load', { body: STANDARD_WORKFLOW })
      const body = unwrap(r)
      if (body.status === 'ok') {
        notify('success', 'Workflows', `Loaded workflow ${body.workflow_id}`)
        await load()
        setSelectedWorkflow(String(body.workflow_id))
      } else {
        notify('error', 'Workflows', String(body.error || 'Could not load workflow'))
      }
    } catch (e) {
      notify('error', 'Workflows', (e as Error)?.message || 'Could not load workflow')
    } finally {
      setBusy(false)
    }
  }

  const runWorkflowAction = async (action: string) => {
    if (!selectedWorkflow) { notify('info', 'Workflows', 'No workflow loaded'); return }
    setBusy(true)
    try {
      const r = await platformCall('POST', `/platform/workflows/${encodeURIComponent(selectedWorkflow)}/${action}`, { body: {} })
      const body = unwrap(r)
      if (body.status === 'ok') {
        notify('success', 'Workflows', `${action} accepted for ${selectedWorkflow}`)
        await load()
      } else {
        notify('error', 'Workflows', String(body.error || 'Workflow action failed'))
      }
    } catch (e) {
      notify('error', 'Workflows', (e as Error)?.message || 'Workflow action failed')
    } finally {
      setBusy(false)
    }
  }

  const engineReady = status.engine !== undefined && status.engine !== 'not initialized'

  return (
    <div>
      <PageHeader
        title="Workflows"
        description="Workflow engine status, loaded workflows, attack surface graph and planned task execution."
        meta={<>
          <div>Engine: {engineReady ? (status.running ? 'Running' : 'Stopped') : 'Not initialized'}</div>
          <div>Workflows: {workflows.length}</div>
          <div>Graph nodes: {String(graphStats.node_count ?? 0)}</div>
        </>}
      />

      <Panel title="Workflow Engine" subtitle="Status of the platform workflow engine and its subscriptions">
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <span className="tag">running={String(Boolean(status.running))}</span>
          <span className="tag">workflows_loaded={String(stats.workflows_loaded ?? 0)}</span>
          <span className="tag">nodes_submitted={String(stats.nodes_submitted ?? 0)}</span>
          <span className="tag">nodes_completed={String(stats.nodes_completed ?? 0)}</span>
          <span className="tag">nodes_failed={String(stats.nodes_failed ?? 0)}</span>
          <span className="tag">nodes_skipped={String(stats.nodes_skipped ?? 0)}</span>
          <span className="tag">data_updates={String(stats.data_updates ?? 0)}</span>
          <button className="ghost" onClick={() => load()} disabled={loading}>Refresh</button>
          <button className="primary" onClick={loadStandardWorkflow} disabled={busy}>Load Standard Workflow</button>
        </div>
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <select value={selectedWorkflow} onChange={(e) => setSelectedWorkflow(e.target.value)} aria-label="Select workflow">
            <option value="">Select workflow</option>
            {workflows.map((w) => <option key={String(w.workflow_id)} value={String(w.workflow_id)}>{String(w.workflow_id)}</option>)}
          </select>
          <button className="ghost" disabled={busy || !selectedWorkflow} onClick={() => runWorkflowAction('start')}>Start</button>
          <button className="ghost" disabled={busy || !selectedWorkflow} onClick={() => runWorkflowAction('pause')}>Pause</button>
          <button className="ghost" disabled={busy || !selectedWorkflow} onClick={() => runWorkflowAction('resume')}>Resume</button>
          <button className="ghost" disabled={busy || !selectedWorkflow} onClick={() => runWorkflowAction('cancel')}>Cancel</button>
        </div>
        <div className="kv" style={{ fontSize: '11px', gridTemplateColumns: '220px 1fr' }}>
          <div>Engine</div><div style={{ wordBreak: 'break-word' }}>{String(status.engine ?? 'not initialized')}</div>
          {Object.entries(stats).map(([k, v]) => (
            <Fragment key={k}>
              <div>{k}</div>
              <div>{String(v ?? '—')}</div>
            </Fragment>
          ))}
        </div>
      </Panel>

      <Panel title="Loaded Workflows" subtitle="Workflow definitions loaded into the engine with current node progress">
        <DataTable
          columns={[
            { key: 'workflow_id', label: 'Workflow' },
            { key: 'state', label: 'State' },
            { key: 'total_nodes', label: 'Nodes' },
            { key: 'completed', label: 'Done' },
            { key: 'running', label: 'Running' },
            { key: 'failed', label: 'Failed' },
            { key: 'pending', label: 'Pending' },
            { key: 'skipped', label: 'Skipped' },
            { key: 'blocked', label: 'Blocked' },
            { key: 'progress_pct', label: 'Progress %' },
          ]}
          data={workflows}
          loading={loading}
          emptyText="No workflows are loaded. Start a workflow to see it here."
        />
      </Panel>

      <Panel title="Attack Surface Graph" subtitle="Relationships between targets and findings, with computed attack paths">
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <span className="tag">nodes={String(graphStats.node_count ?? 0)}</span>
          <span className="tag">edges={String(graphStats.edge_count ?? 0)}</span>
          <span className="tag">components={String(graphStats.connected_components ?? 0)}</span>
          <span className="tag">max_risk={String(graphStats.max_risk ?? 0)}</span>
          <span className="tag">attack_paths={attackPaths.length}</span>
          <button className="ghost" onClick={() => loadGraph(true)} disabled={loading}>Rebuild from database</button>
        </div>
        <DataTable
          columns={[
            { key: 'severity', label: 'Severity' },
            { key: 'risk_score', label: 'Risk' },
            { key: 'length', label: 'Length' },
            { key: 'description', label: 'Path' },
          ]}
          data={attackPaths}
          loading={loading}
          emptyText="No attack paths in the graph yet"
        />
      </Panel>

      <Panel title="Recent Platform Events" subtitle="Latest events on the platform event bus (newest first)">
        <DataTable
          columns={[
            { key: 'kind', label: 'Event' },
            { key: 'source_module', label: 'Source' },
            { key: 'program_id', label: 'Program' },
            { key: 'asset', label: 'Asset' },
            { key: 'confidence', label: 'Confidence' },
            { key: 'created_at', label: 'Time' },
          ]}
          data={events}
          loading={loading}
          emptyText="No platform events recorded yet"
        />
      </Panel>
    </div>
  )
}
