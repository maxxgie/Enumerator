import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

const ENGINES = [
  { id: 'vuln', label: 'Injection (SQLi/NoSQL/Command/SSTI/LDAP/XXE)' },
  { id: 'access', label: 'Access Control (IDOR/BOLA)' },
  { id: 'api', label: 'API Security' },
  { id: 'auth', label: 'Auth / JWT' },
  { id: 'cloud', label: 'Cloud & Storage Exposure' },
  { id: 'ssrf', label: 'SSRF (canary callback)' },
  { id: 'logic', label: 'Business Logic (scenario templates)' }
]

export function DetectionScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { runDetection, getFindings, getVulnCandidates, runWorkflow } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [engine, setEngine] = useState('vuln')
  const [kind, setKind] = useState('idor')
  const [classes, setClasses] = useState('sqli,nosql,command,ssti,ldap,xxe')
  const [location, setLocation] = useState('')
  const [token, setToken] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [limit, setLimit] = useState(100)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<unknown>(null)
  const [findings, setFindings] = useState<RowData[]>([])
  const [candidates, setCandidates] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [f, c] = await Promise.all([
        getFindings(activeProgramId ?? undefined),
        getVulnCandidates(activeProgramId ?? undefined)
      ])
      setFindings(Array.isArray(f?.findings) ? f.findings : [])
      setCandidates(Array.isArray(c?.candidates) ? c.candidates : [])
    } catch { setFindings([]); setCandidates([]) } finally { setLoading(false) }
  }, [getFindings, getVulnCandidates, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const run = async () => {
    setBusy(true); setResult(null)
    try {
      const body: { engine: string; program_id?: number | null; limit: number; authorized: boolean; classes?: string[]; location?: string; kind?: string; token?: string } = { engine, program_id: activeProgramId ?? undefined, limit, authorized }
      if (engine === 'vuln') { body.classes = classes.split(',').map((s) => s.trim()).filter(Boolean); if (location) body.location = location }
      if (engine === 'access' || engine === 'api') body.kind = kind
      if (engine === 'auth') body.token = token
      const r = await runDetection(body)
      setResult(r)
      if (r?.status === 'ok') { notify('success', 'Detection', `${engine} scan complete`); await load() }
      else notify('error', 'Detection', r?.error || 'Failed')
    } catch (e) { notify('error', 'Detection', (e as Error)?.message || 'Failed') } finally { setBusy(false) }
  }

  const runFlow = async () => {
    setBusy(true)
    try {
      const r = await runWorkflow(activeProgramId ?? undefined)
      if (r?.status === 'ok') notify('info', 'Workflow', `Workflow queued (job #${r.job_id})`)
      else notify('error', 'Workflow', r?.error || 'Failed')
    } catch (e) { notify('error', 'Workflow', (e as Error)?.message || 'Failed') } finally { setBusy(false) }
  }

  return (
    <div>
      <PageHeader title="Detection" description="Run detection engines and review findings."
        meta={<><div>Findings: {findings.length}</div><div>Candidates: {candidates.length}</div></>} />

      <Panel title="Run Engine">
        <div className="formgrid">
          <label>Engine
            <select value={engine} onChange={(e) => setEngine(e.target.value)}>
              {ENGINES.map((e) => <option key={e.id} value={e.id}>{e.label}</option>)}
            </select>
          </label>
          {(engine === 'access' || engine === 'api') && (
            <label>Kind
              <input value={kind} onChange={(e) => setKind(e.target.value)} />
            </label>
          )}
          {engine === 'vuln' && <>
            <label>Classes
              <input value={classes} onChange={(e) => setClasses(e.target.value)} />
            </label>
            <label>Location (optional)
              <input value={location} onChange={(e) => setLocation(e.target.value)} placeholder="url or param location" />
            </label>
          </>}
          {engine === 'auth' && (
            <label>JWT
              <input value={token} onChange={(e) => setToken(e.target.value)} placeholder="eyJ…" />
            </label>
          )}
          <label>Limit
            <input type="number" value={limit} onChange={(e) => setLimit(Number(e.target.value) || 100)} />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10, gap: 10 }}>
          <button className="primary" onClick={run} disabled={busy}>{busy ? 'Running…' : 'Run Scan'}</button>
          <button className="ghost" onClick={runFlow} disabled={busy}>Run Full Workflow</button>
          <label className="chk"><input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} /> Authorized</label>
        </div>
        {result != null && <pre className="jsont">{JSON.stringify(result, null, 2)}</pre>}
      </Panel>

      <div className="section-title">Findings</div>
      <DataTable columns={[{ key: 'title', label: 'Title' }, { key: 'severity', label: 'Severity' }, { key: 'status', label: 'Status' }, { key: 'service', label: 'Service' }]} data={findings} loading={loading} />

      <div className="section-title">Vulnerability Candidates</div>
      <DataTable columns={[{ key: 'id', label: 'ID' }, { key: 'class', label: 'Class' }, { key: 'status', label: 'Status' }, { key: 'location', label: 'Location' }]} data={candidates} loading={loading} />
    </div>
  )
}