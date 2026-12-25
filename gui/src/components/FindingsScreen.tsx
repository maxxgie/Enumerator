import { useCallback, useEffect, useState } from 'react'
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

const STATUSES = ['new', 'confirmed', 'assigned', 'in_progress', 'resolved', 'verified', 'closed', 'false_positive', 'accepted_risk', 'suppressed']
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const WORKFLOW_STATES = ['new', 'reviewing', 'confirmed', 'assigned', 'in_progress', 'fixed', 'verified', 'closed']

export function FindingsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { platformCall } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const { notify } = useNotifyStore()

  const [findings, setFindings] = useState<RowData[]>([])
  const [bridgeStats, setBridgeStats] = useState<Record<string, unknown>>({})
  const [validationStats, setValidationStats] = useState<Record<string, unknown>>({})
  const [validators, setValidators] = useState<RowData[]>([])
  const [statusFilter, setStatusFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  // Persisted findings from scans (Nuclei, ZAP, security checks)
  const [dbFindings, setDbFindings] = useState<RowData[]>([])
  const [dbStats, setDbStats] = useState<Record<string, unknown>>({})
  const [dbSources, setDbSources] = useState<string[]>([])
  const [dbSeverity, setDbSeverity] = useState('all')
  const [dbWorkflow, setDbWorkflow] = useState('all')
  const [dbSource, setDbSource] = useState('all')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [detail, setDetail] = useState<RowData | null>(null)
  const [detailEvidence, setDetailEvidence] = useState<RowData[]>([])
  const [allowedTransitions, setAllowedTransitions] = useState<string[]>([])
  const [transitionTarget, setTransitionTarget] = useState('')
  const [transitionNote, setTransitionNote] = useState('')
  const [assignee, setAssignee] = useState('')
  const [newSeverity, setNewSeverity] = useState('')
  const [actionBusy, setActionBusy] = useState(false)

  const [candidateId, setCandidateId] = useState('')
  const [vulnClass, setVulnClass] = useState('')
  const [title, setTitle] = useState('')
  const [location, setLocation] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [confidence, setConfidence] = useState('low')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const query: Record<string, unknown> = { limit: 200 }
      if (statusFilter !== 'all') query.status = statusFilter
      if (severityFilter !== 'all') query.severity = severityFilter
      const [listRes, bridgeRes, validationRes, validatorsRes] = await Promise.all([
        platformCall('GET', '/platform/findings/list', { query }),
        platformCall('GET', '/platform/findings/status'),
        platformCall('GET', '/platform/validation/status'),
        platformCall('GET', '/platform/validation/validators'),
      ])
      const listBody = unwrap(listRes)
      const bridgeBody = unwrap(bridgeRes)
      const validationBody = unwrap(validationRes)
      const validatorsBody = unwrap(validatorsRes)
      setFindings(Array.isArray(listBody.findings) ? (listBody.findings as RowData[]) : [])
      setBridgeStats(bridgeBody)
      setValidationStats(asRecord(validationBody.stats))
      setValidators(Array.isArray(validatorsBody.validators) ? (validatorsBody.validators as RowData[]) : [])
    } catch {
      setFindings([])
    } finally {
      setLoading(false)
    }
  }, [platformCall, statusFilter, severityFilter])

  const loadDbFindings = useCallback(async () => {
    const query: Record<string, unknown> = { limit: 200 }
    if (activeProgramId != null) query.program_id = activeProgramId
    if (dbSeverity !== 'all') query.severity = dbSeverity
    if (dbWorkflow !== 'all') query.workflow_status = dbWorkflow
    if (dbSource !== 'all') query.source = dbSource
    try {
      const r = await platformCall('GET', '/platform/findings/database', { query })
      const body = unwrap(r)
      setDbFindings(Array.isArray(body.findings) ? (body.findings as RowData[]) : [])
      setDbStats(asRecord(body.stats))
      setDbSources(Array.isArray(body.sources) ? (body.sources as string[]) : [])
    } catch {
      setDbFindings([])
      setDbStats({})
      setDbSources([])
    }
  }, [platformCall, activeProgramId, dbSeverity, dbWorkflow, dbSource])

  useEffect(() => { load() }, [load, refreshKey])
  useEffect(() => { loadDbFindings() }, [loadDbFindings, refreshKey])

  const openFinding = async (row: RowData) => {
    const id = Number(row.id)
    if (!Number.isFinite(id)) return
    setSelectedId(id)
    setDetail(row)
    setDetailEvidence([])
    setAllowedTransitions([])
    setTransitionTarget('')
    setTransitionNote('')
    try {
      const r = await platformCall('GET', `/platform/findings/database/${id}`)
      const body = unwrap(r)
      if (body.status === 'ok' && body.finding && typeof body.finding === 'object') {
        const f = body.finding as RowData
        setDetail(f)
        setDetailEvidence(Array.isArray(body.evidence) ? (body.evidence as RowData[]) : [])
        const allowed = Array.isArray(body.allowed_transitions)
          ? (body.allowed_transitions as string[]) : []
        setAllowedTransitions(allowed)
        setTransitionTarget(allowed[0] || '')
        setAssignee(String(f.assignee || ''))
        setNewSeverity(String(f.severity || ''))
      }
    } catch {
      // keep the row preview
    }
  }

  const runDbAction = async (path: string, payload: Record<string, unknown>, label: string) => {
    if (selectedId == null) { notify('info', 'Findings', 'Select a finding first'); return }
    setActionBusy(true)
    try {
      const r = await platformCall('POST', path, { body: payload })
      const body = unwrap(r)
      if (body.status === 'ok') {
        notify('success', 'Findings', label)
        await loadDbFindings()
        if (detail) await openFinding({ id: selectedId })
      } else {
        notify('error', 'Findings', String(body.error || 'Action failed'))
      }
    } catch (e) {
      notify('error', 'Findings', (e as Error)?.message || 'Action failed')
    } finally {
      setActionBusy(false)
    }
  }

  const runCandidateAction = async (kind: 'validate' | 'process') => {
    const id = Number(candidateId)
    if (!candidateId.trim() || !Number.isFinite(id)) {
      notify('info', 'Findings', 'Enter a candidate ID first')
      return
    }
    setBusy(true)
    try {
      const r = await platformCall('POST', `/platform/findings/${kind}`, {
        body: { program_id: activeProgramId ?? undefined, candidate_id: id },
      })
      const body = unwrap(r)
      if (body.status === 'ok') {
        notify('success', 'Findings', `Candidate ${id} queued (task ${body.task_id ?? '?'})`)
      } else {
        notify('error', 'Findings', String(body.error || r?.error || 'Request failed'))
      }
      await load()
    } catch (e) {
      notify('error', 'Findings', (e as Error)?.message || 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const submitCandidate = async () => {
    if (!vulnClass.trim()) {
      notify('info', 'Findings', 'Enter a vulnerability class')
      return
    }
    setBusy(true)
    try {
      const r = await platformCall('POST', '/platform/findings/candidates', {
        body: {
          program_id: activeProgramId ?? undefined,
          class: vulnClass.trim(),
          title: title.trim(),
          location: location.trim(),
          severity,
          confidence,
          source_module: 'gui',
        },
      })
      const body = unwrap(r)
      if (body.status === 'ok') {
        notify('success', 'Findings', 'Candidate submitted')
        setVulnClass(''); setTitle(''); setLocation('')
        await load()
      } else {
        notify('error', 'Findings', String(body.error || 'Submit failed'))
      }
    } catch (e) {
      notify('error', 'Findings', (e as Error)?.message || 'Submit failed')
    } finally {
      setBusy(false)
    }
  }

  const pipelineStats = asRecord(bridgeStats.stats)
  const pipeline = pipelineStats.pipeline ? asRecord(pipelineStats.pipeline) : {}
  const pipelineByStatus = asRecord(pipeline.by_status)
  const pipelineBySeverity = asRecord(pipeline.by_severity)
  const queueStats = pipelineStats.queue ? asRecord(pipelineStats.queue) : {}
  const dbBySeverity = asRecord(dbStats.by_severity)
  const dbBySource = asRecord(dbStats.by_source)
  const dbByWorkflow = asRecord(dbStats.by_workflow_status)

  return (
    <div>
      <PageHeader
        title="Findings"
        description="Scan findings from ZAP, Nuclei and security checks, plus the findings pipeline and validation engine."
        meta={<>
          <div>Scan findings: {dbFindings.length} / {Number(dbStats.total ?? 0)}</div>
          <div>Pipeline findings: {findings.length}</div>
          <div>Validators: {validators.length}</div>
        </>}
      />

      <Panel title="Scan Findings (ZAP, Nuclei & Checks)" subtitle="Persisted findings from executed engines and scans">
        <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <span className="tag">total={String(dbStats.total ?? 0)}</span>
          {Object.entries(dbBySource).map(([k, v]) => <span key={`src-${k}`} className="tag">source:{k}={String(v)}</span>)}
          {Object.entries(dbBySeverity).map(([k, v]) => <span key={`sev-${k}`} className={`tag sev-bar ${k.toLowerCase()}`}>{k}={String(v)}</span>)}
          {Object.entries(dbByWorkflow).map(([k, v]) => <span key={`wf-${k}`} className="tag">state:{k}={String(v)}</span>)}
        </div>
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <select value={dbSource} onChange={(e) => setDbSource(e.target.value)} aria-label="Filter scan findings by source">
            <option value="all">All sources</option>
            {dbSources.map((s) => <option key={s} value={s}>{s}</option>)}
            <option value="zap">zap</option>
            <option value="nuclei">nuclei</option>
          </select>
          <select value={dbSeverity} onChange={(e) => setDbSeverity(e.target.value)} aria-label="Filter scan findings by severity">
            <option value="all">All severities</option>
            {['critical', 'high', 'medium', 'low', 'informational'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={dbWorkflow} onChange={(e) => setDbWorkflow(e.target.value)} aria-label="Filter scan findings by workflow state">
            <option value="all">All workflow states</option>
            {WORKFLOW_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <button className="ghost" onClick={() => loadDbFindings()} disabled={loading || actionBusy}>Refresh</button>
        </div>
        <DataTable
          columns={[
            { key: 'id', label: 'ID' },
            { key: 'title', label: 'Title' },
            { key: 'severity', label: 'Severity' },
            { key: 'service', label: 'Source' },
            { key: 'workflow_status', label: 'Workflow' },
            { key: 'status', label: 'Status' },
            { key: 'subdomain', label: 'Asset' },
            { key: 'assignee', label: 'Assignee' },
            { key: 'created_at', label: 'Created' },
          ]}
          data={dbFindings}
          draggable={true}
          groupBy="severity"
          hoverPreview={true}
          loading={loading}
          onRowClick={(row) => { void openFinding(row) }}
          emptyText="No scan findings for this program yet"
        />
      </Panel>

      {detail && (
        <div className="split2">
          <Panel title={`Finding #${selectedId ?? detail.id} Details`} subtitle={String(detail.title || '')}>
            <div className="kv" style={{ fontSize: '11px' }}>
              {Object.entries(detail).map(([k, v]) => [
                <div key={`k-${k}`}>{k}</div>,
                <div key={`v-${k}`} style={{ wordBreak: 'break-word' }}>{typeof v === 'object' ? JSON.stringify(v) : String(v ?? '—')}</div>,
              ])}
            </div>
            {allowedTransitions.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap' }}>
                  <select value={transitionTarget} onChange={(e) => setTransitionTarget(e.target.value)} aria-label="Transition target">
                    {allowedTransitions.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                  <input value={transitionNote} onChange={(e) => setTransitionNote(e.target.value)} placeholder="Note" style={{ flex: 1 }} />
                  <button className="primary" disabled={actionBusy || !transitionTarget}
                    onClick={() => runDbAction(`/platform/findings/database/${selectedId}/transition`,
                      { target: transitionTarget, note: transitionNote }, `Moved to ${transitionTarget}`)}>
                    Transition
                  </button>
                </div>
              </div>
            )}
            <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginTop: 8 }}>
              <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Assignee" />
              <button className="ghost" disabled={actionBusy || !assignee.trim()}
                onClick={() => runDbAction(`/platform/findings/database/${selectedId}/assign`,
                  { assignee: assignee.trim() }, `Assigned to ${assignee.trim()}`)}>
                Assign
              </button>
              <select value={newSeverity} onChange={(e) => setNewSeverity(e.target.value)} aria-label="Finding severity">
                {['critical', 'high', 'medium', 'low', 'informational'].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <button className="ghost" disabled={actionBusy || !newSeverity}
                onClick={() => runDbAction(`/platform/findings/database/${selectedId}/severity`,
                  { severity: newSeverity }, `Severity set to ${newSeverity}`)}>
                Set Severity
              </button>
            </div>
          </Panel>
          <Panel title="Evidence" subtitle="Linked evidence records and raw output">
            <div className="kv" style={{ fontSize: '11px' }}>
              <div>Evidence field</div><div style={{ wordBreak: 'break-word' }}>{String(detail.evidence || 'No evidence text')}</div>
              <div>Evidence records</div><div>{detailEvidence.length}</div>
            </div>
            {detailEvidence.length > 0 && (
              <div style={{ fontSize: '11px', marginTop: 8 }}>
                {detailEvidence.map((e) => <div key={String(e.id)}>#{String(e.id)} — {String(e.created_at || '')}</div>)}
              </div>
            )}
          </Panel>
        </div>
      )}

      <Panel title="Findings Pipeline" subtitle="Findings intelligence pipeline, validation engine and queue">
        <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <span className="tag">initialized={String(bridgeStats.initialized ?? false)}</span>
          <span className="tag">pipeline_total={String(pipeline.total ?? 0)}</span>
          <span className="tag">linked_findings={String(pipelineStats.linked_findings ?? 0)}</span>
          <span className="tag">validation_passed={String(validationStats.passed ?? 0)}</span>
          <span className="tag">validation_failed={String(validationStats.failed ?? 0)}</span>
          <span className="tag">validation_errors={String(validationStats.errors ?? validationStats.error ?? 0)}</span>
        </div>
        <div className="kv" style={{ fontSize: '11px', gridTemplateColumns: '220px 1fr' }}>
          <div>Pipeline by status</div><div>{JSON.stringify(pipelineByStatus)}</div>
          <div>Pipeline by severity</div><div>{JSON.stringify(pipelineBySeverity)}</div>
          <div>Queue</div><div style={{ wordBreak: 'break-word' }}>{JSON.stringify(queueStats)}</div>
        </div>
      </Panel>

      <Panel title="Findings Pipeline Entries" subtitle="Validated findings held by the findings intelligence pipeline">
        <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by status">
            <option value="all">All statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} aria-label="Filter by severity">
            <option value="all">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <button className="ghost" onClick={() => load()} disabled={loading || busy}>Refresh</button>
        </div>
        <DataTable
          columns={[
            { key: 'finding_id', label: 'ID' },
            { key: 'title', label: 'Title' },
            { key: 'severity', label: 'Severity' },
            { key: 'status', label: 'Status' },
            { key: 'validation_state', label: 'Validation' },
            { key: 'affected_asset', label: 'Asset' },
            { key: 'confidence', label: 'Confidence' },
            { key: 'risk_score', label: 'Risk' },
          ]}
          data={findings}
          draggable={true}
          loading={loading}
          emptyText="No pipeline findings match the filter"
        />
      </Panel>

      <Panel title="Submit Candidate" subtitle="Send a detection to the findings bridge. It is validated and then saved as a finding.">
        <div className="formgrid">
          <label>Vulnerability class<input value={vulnClass} onChange={(e) => setVulnClass(e.target.value)} placeholder="e.g. xss" /></label>
          <label>Title<input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Optional title" /></label>
          <label>Location<input value={location} onChange={(e) => setLocation(e.target.value)} placeholder="URL or endpoint" /></label>
          <label>Severity
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <label>Confidence
            <select value={confidence} onChange={(e) => setConfidence(e.target.value)}>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
            </select>
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={submitCandidate} disabled={busy || !vulnClass.trim()}>Submit Candidate</button>
        </div>
      </Panel>

      <Panel title="Candidate Actions" subtitle="Validate a saved candidate, or validate and promote it to a finding">
        <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap' }}>
          <input
            value={candidateId}
            onChange={(e) => setCandidateId(e.target.value)}
            placeholder="Candidate ID"
            aria-label="Candidate ID"
            style={{ width: 160 }}
          />
          <button className="ghost" onClick={() => runCandidateAction('validate')} disabled={busy}>Validate</button>
          <button className="ghost" onClick={() => runCandidateAction('process')} disabled={busy}>Validate and Promote</button>
        </div>
      </Panel>

      <Panel title="Validation Engine" subtitle="Registered validators and validation results">
        <div className="rowfoot" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <span className="tag">total={String(validationStats.total_attempts ?? validationStats.total ?? 0)}</span>
          <span className="tag">passed={String(validationStats.passed ?? 0)}</span>
          <span className="tag">failed={String(validationStats.failed ?? 0)}</span>
          <span className="tag">partial={String(validationStats.partial ?? 0)}</span>
          <span className="tag">errors={String(validationStats.errors ?? validationStats.error ?? 0)}</span>
        </div>
        <DataTable
          columns={[
            { key: 'name', label: 'Validator' },
            { key: 'type', label: 'Type' },
            { key: 'weight', label: 'Weight' },
            { key: 'enabled', label: 'Enabled' },
            { key: 'description', label: 'Description' },
          ]}
          data={validators}
          loading={loading}
          emptyText="No validators registered"
        />
      </Panel>
    </div>
  )
}
