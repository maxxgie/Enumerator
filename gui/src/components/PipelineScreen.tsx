import { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'

type RowData = Record<string, unknown>

interface Stage {
  key: string
  capability: string
  module: string
  mode: 'workflow' | 'report' | 'manual'
  link: string
}

const STAGES: Stage[] = [
  { key: 'discover', capability: 'Discover every asset in scope', module: 'recon', mode: 'workflow', link: '/recon/recon' },
  { key: 'map', capability: 'Map technologies, APIs, parameters, relationships', module: 'intelligence', mode: 'workflow', link: '/recon/technologies' },
  { key: 'detect', capability: 'Detect likely weaknesses (safe, standard checks)', module: 'security', mode: 'workflow', link: '/security/security' },
  { key: 'correlate', capability: 'Correlate evidence from multiple sources', module: 'intelligence', mode: 'workflow', link: '/security/attackpath' },
  { key: 'confirm', capability: 'Actively confirm injections (payloads + differential + OOB)', module: 'active-confirm', mode: 'workflow', link: '/security/active-confirm' },
  { key: 'score', capability: 'Assign confidence scores', module: 'security', mode: 'workflow', link: '/security/quality' },
  { key: 'report', capability: 'Produce professional reports with reproducible evidence', module: 'reports', mode: 'report', link: '/findings/reports' },
  { key: 'lifecycle', capability: 'Track vulnerability lifecycle (discovery to submission)', module: 'claims', mode: 'manual', link: '/security/claims' },
  { key: 'verify', capability: 'Verify findings before reporting', module: 'validate', mode: 'manual', link: '/security/validate' },
]

const TERMINAL = ['done', 'completed', 'failed', 'cancelled']

export function PipelineScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { fetchModuleMeta, runModuleAction, getJob } = useApi()
  const { notify } = useNotifyStore()
  const navigate = useNavigate()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const activeProgramName = useAppStore((s) => s.activeProgramName)
  const [meta, setMeta] = useState<RowData | null>(null)
  const [running, setRunning] = useState(false)
  const [lastRun, setLastRun] = useState<string>('idle')

  const load = useCallback(async () => {
    try { setMeta(await fetchModuleMeta('pipeline', activeProgramId)) }
    catch { setMeta(null) }
  }, [fetchModuleMeta, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const poll = async (jobId: number): Promise<string> => {
    for (let i = 0; i < 200; i++) {
      await new Promise((r) => setTimeout(r, 2000))
      try {
        const r = await getJob(jobId)
        const job = r?.job
        if (job && TERMINAL.includes(job.status)) return job.status
      } catch { /* transient */ }
    }
    return 'running'
  }

  const runAll = async () => {
    if (activeProgramId == null) { notify('error', 'Pipeline', 'Select a project first'); return }
    setRunning(true); setLastRun('running')
    try {
      const res = await runModuleAction('pipeline', 'Run Full Pipeline', activeProgramId)
      if (res?.status === 'ok' && res.background && res.job_id != null) {
        notify('info', 'Pipeline', `Full pipeline queued (task #${res.job_id})`)
        const final = await poll(res.job_id)
        setLastRun(final)
        if (final === 'completed' || final === 'done') {
          notify('success', 'Pipeline', `Pipeline finished for ${activeProgramName || 'project'}`)
        } else if (final === 'failed') {
          notify('error', 'Pipeline', 'Pipeline failed — see the task log')
        } else if (final === 'cancelled') {
          notify('warning', 'Pipeline', 'Pipeline cancelled')
        } else {
          notify('info', 'Pipeline', 'Pipeline still running in the background')
        }
        await load()
      } else if (res?.status === 'unsupported') {
        notify('warning', 'Pipeline', res?.error || 'No runnable pipeline')
        setLastRun('idle')
      } else {
        notify('error', 'Pipeline', res?.error || `Failed (HTTP ${res?.http_status ?? 'error'})`)
        setLastRun('failed')
      }
    } catch (e) {
      notify('error', 'Pipeline', (e as Error)?.message || 'Failed')
      setLastRun('failed')
    } finally { setRunning(false) }
  }

  const cards: Array<{ label: string; value: number | string }> =
    Array.isArray(meta?.cards) && meta.cards.length ? meta.cards : []

  return (
    <div>
      <PageHeader
        title="Pipeline"
        description="End-to-end bug-finding workflow, executed sequentially on the task queue."
        meta={
          <>
            <div>Program: {activeProgramName || '—'}</div>
            <div>State: {lastRun}</div>
          </>
        }
      />
      {cards.length > 0 && (
        <div className="metrics">
          {cards.map((c) => (
            <div key={c.label} className="metric">
              <div className="metric-value">{c.value}</div>
              <div className="metric-label">{c.label}</div>
            </div>
          ))}
        </div>
      )}
      <Panel title="Run Full Pipeline">
        <div className="rowfoot" style={{ gap: 10 }}>
          <button className="primary" disabled={running || activeProgramId == null} onClick={runAll}>
            {running ? 'Running…' : 'Run Full Pipeline'}
          </button>
          <button className="ghost" disabled={running} onClick={load}>Refresh</button>
          <span className="tag">
            {activeProgramId == null ? 'no project selected' : `project #${activeProgramId}`}
          </span>
        </div>
      </Panel>
      <div className="section-title">Stages (executed in order)</div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>#</th><th>Capability</th><th>Module</th><th>Mode</th><th></th></tr>
          </thead>
          <tbody>
            {STAGES.map((s, i) => (
              <tr key={s.key}>
                <td>{i + 1}</td>
                <td>{s.capability}</td>
                <td>{s.module}</td>
                <td>{s.mode}</td>
                <td>
                  <button className="ghost" onClick={() => navigate(s.link)}>
                    {s.mode === 'manual' ? 'Open' : 'View'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}