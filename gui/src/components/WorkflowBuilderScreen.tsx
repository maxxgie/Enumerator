import { useCallback, useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

const STEP_TYPES: { id: string; label: string }[] = [
  { id: 'recon', label: 'Reconnaissance' },
  { id: 'assets', label: 'Assets' },
  { id: 'crawl', label: 'Crawl' },
  { id: 'http', label: 'HTTP Probe' },
  { id: 'js', label: 'JavaScript' },
  { id: 'api', label: 'API' },
  { id: 'vuln', label: 'Vulnerability' },
  { id: 'validate', label: 'Validate' },
  { id: 'report', label: 'Report' },
]

function stepLabel(id: string): string {
  const s = STEP_TYPES.find((x) => x.id === id)
  return s ? s.label : id
}

function asRecord(value: unknown): any {
  return value && typeof value === 'object' ? value : {}
}

interface WorkflowForm {
  name: string
  program_id: number | ''
  definition: { steps: Array<{ name: string; depends_on?: string[] }> }
}

export function WorkflowBuilderScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const {
    listWorkflows,
    createWorkflow,
    deleteWorkflow,
    runAutomationWorkflow,
    suggestWorkflow,
    createAutomationSchedule,
  } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)

  const [workflows, setWorkflows] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [suggestBusy, setSuggestBusy] = useState(false)
  const [createBusy, setCreateBusy] = useState(false)
  const [selectedWorkflow, setSelectedWorkflow] = useState<string>('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState<WorkflowForm>({
    name: '',
    program_id: activeProgramId ?? '',
    definition: { steps: [] },
  })
  const [suggestion, setSuggestion] = useState<{ name: string; definition: Record<string, unknown>; hints: string[] } | null>(null)
  const [suggestionSource, setSuggestionSource] = useState<{ recon: number; findings: number; assets: number }>({ recon: 0, findings: 0, assets: 0 })
  const [selectedPreset, setSelectedPreset] = useState<string>('')

  const load = useCallback(async () => {
    if (activeProgramId == null) { setWorkflows([]); return }
    setLoading(true)
    try {
      const rows = await listWorkflows(activeProgramId)
      setWorkflows(rows)
    } catch {
      setWorkflows([])
    } finally {
      setLoading(false)
    }
  }, [listWorkflows, activeProgramId, refreshKey])

  useEffect(() => { load() }, [load])

  const loadSuggestion = useCallback(async () => {
    if (activeProgramId == null) return
    setSuggestBusy(true)
    try {
      const res = await suggestWorkflow(activeProgramId, undefined, selectedPreset || undefined)
      const body = (res ?? {}) as Record<string, unknown>
      if (body.status === 'ok') {
        setSuggestion({
          name: String(body.name || `Workflow (program ${activeProgramId})`),
          definition: asRecord(body.definition),
          hints: Array.isArray(body.hints) ? (body.hints as string[]) : [],
        })
        setSuggestionSource({
          recon: Number(body.recon_count ?? 0),
          findings: Number(body.finding_count ?? 0),
          assets: Number(body.asset_count ?? 0),
        })
      } else {
        notify('error', 'Suggest', String(body.error || 'Could not suggest workflow'))
      }
    } catch (e) {
      notify('error', 'Suggest', (e as Error)?.message || 'Failed to suggest workflow')
    } finally {
      setSuggestBusy(false)
    }
  }, [suggestWorkflow, activeProgramId, notify])

  const applySuggestion = useCallback(() => {
    if (!suggestion) return
    setForm((prev) => ({
      ...prev,
      name: suggestion.name,
      definition: suggestion.definition as { steps: Array<{ name: string; depends_on?: string[] }> },
    }))
    setShowForm(true)
    notify('info', 'Workflow Builder', 'Suggestion applied to the form')
  }, [suggestion])

  const addStep = useCallback((type: string) => {
    setForm((prev) => ({
      ...prev,
      definition: {
        steps: [...prev.definition.steps, { name: type, depends_on: prev.definition.steps.length ? [prev.definition.steps[prev.definition.steps.length - 1].name] : [] }],
      },
    }))
  }, [])

  const removeStep = useCallback((idx: number) => {
    setForm((prev) => {
      const steps = [...prev.definition.steps]
      steps.splice(idx, 1)
      // Re-wire depends_on for remaining steps
      for (let i = 1; i < steps.length; i++) {
        const prevName = steps[i - 1].name
        steps[i].depends_on = steps[i].depends_on?.filter((d) => d !== prevName) ?? []
        if (!steps[i].depends_on?.length && i > 0) steps[i].depends_on = [prevName]
      }
      return { ...prev, definition: { steps } }
    })
  }, [])

  const reorderStep = useCallback((from: number, to: number) => {
    setForm((prev) => {
      const steps = [...prev.definition.steps]
      const [moved] = steps.splice(from, 1)
      steps.splice(to, 0, moved)
      for (let i = 1; i < steps.length; i++) {
        const prevName = steps[i - 1].name
        steps[i].depends_on = steps[i].depends_on?.filter((d) => d !== prevName) ?? []
        if (!steps[i].depends_on?.length && i > 0) steps[i].depends_on = [prevName]
      }
      return { ...prev, definition: { steps } }
    })
  }, [])

  const updateStepDepends = useCallback((idx: number, dep: string) => {
    setForm((prev) => {
      const steps = [...prev.definition.steps]
      steps[idx].depends_on = dep ? [dep] : []
      return { ...prev, definition: { steps } }
    })
  }, [])

  const create = async () => {
    if (!form.name.trim()) { notify('error', 'Workflow Builder', 'Name required'); return }
    if (typeof form.program_id !== 'number') { notify('error', 'Workflow Builder', 'Program required'); return }
    if (!form.definition.steps.length) { notify('error', 'Workflow Builder', 'Add at least one step'); return }
    setCreateBusy(true)
    try {
      const res = await createWorkflow({
        name: form.name.trim(),
        program_id: form.program_id as number,
        definition: form.definition,
      })
      const body = asRecord(res)
      if (body.status === 'ok') {
        notify('success', 'Workflow Builder', `Created workflow "${body.workflow?.id ?? body.id}"`)
        setShowForm(false)
        setForm({ name: '', program_id: activeProgramId ?? '', definition: { steps: [] } })
        setSuggestion(null)
        await load()
      } else {
        notify('error', 'Workflow Builder', body.error || 'Failed to create workflow')
      }
    } catch (e) {
      notify('error', 'Workflow Builder', (e as Error)?.message || 'Failed')
    } finally {
      setCreateBusy(false)
    }
  }

  const remove = async (id: number) => {
    if (!window.confirm('Delete this workflow and its schedules?')) return
    setBusy(true)
    try {
      const res = await deleteWorkflow(id)
      const body = asRecord(res)
      if (body.status === 'ok') {
        notify('success', 'Workflow Builder', 'Workflow deleted')
        await load()
        if (selectedWorkflow === String(id)) setSelectedWorkflow('')
      } else {
        notify('error', 'Workflow Builder', body.error || 'Failed to delete')
      }
    } catch (e) {
      notify('error', 'Workflow Builder', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const runNow = async (id: number) => {
    setBusy(true)
    try {
      const res = await runAutomationWorkflow(id)
      const body = asRecord(res)
      if (body.status === 'ok') {
        notify('success', 'Workflow Builder', `Workflow #${id} started`)
      } else {
        notify('error', 'Workflow Builder', body.error || 'Failed to run')
      }
    } catch (e) {
      notify('error', 'Workflow Builder', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const scheduleThis = async (id: number) => {
    setBusy(true)
    try {
      const cron = window.prompt('Cron expression (e.g. "0 2 * * *" or "every 1 h"):', 'every 1 h')
      if (!cron) return
      const res = await createAutomationSchedule({
        workflow_id: id,
        cron: cron.trim(),
        enabled: true,
      })
      const body = asRecord(res)
      if (body.status === 'ok') {
        notify('success', 'Schedule', `Scheduled workflow #${id}`)
        await load()
      } else {
        notify('error', 'Schedule', body.error || 'Failed to schedule')
      }
    } catch (e) {
      notify('error', 'Schedule', (e as Error)?.message || 'Failed')
    } finally {
      setBusy(false)
    }
  }

  const stepsJson = JSON.stringify(form.definition, null, 2)

  return (
    <div>
      <PageHeader
        title="Workflow Builder"
        description="Create automation workflows from recon findings and schedule them to run targeted checks."
        meta={<>
          <div>Workflows: {workflows.length}</div>
          <div>Program: {activeProgramId ?? 'none selected'}</div>
        </>}
      />

      <Panel title="Suggest from Recon" subtitle="Build a workflow from what recon has already found for this program">
        <div className="rowfoot" style={{ marginBottom: 10, gap: 8, flexWrap: 'wrap' }}>
          <span className="tag">recon results: {suggestionSource.recon}</span>
          <span className="tag">findings: {suggestionSource.findings}</span>
          <span className="tag">assets: {suggestionSource.assets}</span>
          <select value={selectedPreset} onChange={(e) => setSelectedPreset(e.target.value)} style={{ minWidth: 140 }}>
            <option value="">auto (from findings)</option>
            <option value="quick">quick</option>
            <option value="recon-only">recon-only</option>
            <option value="assets-only">assets-only</option>
            <option value="crawl-only">crawl-only</option>
            <option value="web-app">web-app</option>
            <option value="api-app">api-app</option>
            <option value="http-js">http-js</option>
            <option value="vuln-validate">vuln-validate</option>
            <option value="report-only">report-only</option>
            <option value="full">full</option>
          </select>
          <button className="ghost" onClick={loadSuggestion} disabled={suggestBusy || activeProgramId == null}>
            {suggestBusy ? 'Suggesting…' : 'Suggest Workflow'}
          </button>
          {suggestion && (
            <>
              <button className="primary" onClick={applySuggestion} disabled={createBusy}>Apply Suggestion</button>
              <button className="ghost" onClick={() => setSuggestion(null)}>Dismiss</button>
            </>
          )}
        </div>
        {suggestion && (
          <div style={{ padding: 8, border: '1px dashed var(--line)', borderRadius: 6, fontSize: 11, color: 'var(--muted)', marginTop: 8 }}>
            {suggestion.hints.map((h, i) => <div key={i}>{h}</div>)}
          </div>
        )}
      </Panel>

      <Panel title="New Workflow" subtitle="Define steps and their execution order">
        <div className="formgrid" style={{ gap: 10 }}>
          <label>
            Name
            <input
              value={form.name}
              onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
              placeholder="XSS Upload Check"
            />
          </label>
          <label>
            Program
            <select
              value={String(form.program_id)}
              onChange={(e) => setForm((p) => ({ ...p, program_id: Number(e.target.value) || '' }))}
            >
              <option value="">Select program</option>
              {activeProgramId != null && <option value={String(activeProgramId)} selected>{`Program ${activeProgramId}`}</option>}
            </select>
          </label>
        </div>

        <div style={{ marginTop: 8 }}>
          <strong>Steps</strong>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
            {STEP_TYPES.map((t) => (
              <button
                key={t.id}
                className="ghost"
                onClick={() => addStep(t.id)}
                title={`Add ${t.label} step`}
              >
                + {t.label}
              </button>
            ))}
          </div>

          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr>
                <th style={{ textAlign: 'left' }}>Step</th>
                <th style={{ textAlign: 'left' }}>Runs After</th>
                <th style={{ textAlign: 'right', width: 120 }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {form.definition.steps.map((step, i) => (
                <tr key={i} style={{ borderBottom: '1px solid var(--line)' }}>
                  <td style={{ padding: '6px 8px' }}>
                    <select
                      value={step.name}
                      onChange={(e) => {
                        const steps = [...form.definition.steps]
                        steps[i].name = e.target.value
                        setForm((p) => ({ ...p, definition: { steps } }))
                      }}
                    >
                      {STEP_TYPES.map((t) => (
                        <option key={t.id} value={t.id}>{t.label}</option>
                      ))}
                    </select>
                  </td>
                  <td style={{ padding: '6px 8px' }}>
                    <select
                      value={step.depends_on?.[0] ?? ''}
                      onChange={(e) => updateStepDepends(i, e.target.value)}
                    >
                      <option value="">(auto / previous)</option>
                      {form.definition.steps.slice(0, i).map((prev, j) => (
                        <option key={j} value={prev.name}>{stepLabel(prev.name)}</option>
                      ))}
                    </select>
                  </td>
                  <td style={{ padding: '6px 8px', textAlign: 'right' }}>
                    <button
                      className="ghost"
                      onClick={() => reorderStep(i, Math.max(0, i - 1))}
                      disabled={i === 0}
                      title="Move up"
                    >
                      ▲
                    </button>{' '}
                    <button
                      className="ghost"
                      onClick={() => reorderStep(i, Math.min(form.definition.steps.length - 1, i + 1))}
                      disabled={i === form.definition.steps.length - 1}
                      title="Move down"
                    >
                      ▼
                    </button>{' '}
                    <button className="ghost" onClick={() => removeStep(i)} title="Remove step">
                      ✕
                    </button>
                  </td>
                </tr>
              ))}
              {form.definition.steps.length === 0 && (
                <tr><td colSpan={3} style={{ padding: 12, color: 'var(--muted)', textAlign: 'center' }}>No steps yet. Add steps above.</td></tr>
              )}
            </tbody>
          </table>

          <details style={{ marginTop: 10, fontSize: '11px' }}>
            <summary>JSON definition</summary>
            <textarea
              value={stepsJson}
              readOnly
              rows={4}
              style={{ width: '100%', fontFamily: 'monospace', fontSize: '10px', marginTop: 4 }}
            />
          </details>
        </div>

        <div className="rowfoot" style={{ marginTop: 12, gap: 8, flexWrap: 'wrap' }}>
          <button className="primary" onClick={create} disabled={createBusy || !form.name.trim() || !form.definition.steps.length}>
            {createBusy ? 'Creating…' : 'Create Workflow'}
          </button>
          <button className="ghost" onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      </Panel>

      {showForm ? null : (
        <>
          <Panel title="Workflows" subtitle="Saved automation workflows for this program">
            <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
              <button className="ghost" onClick={() => load()} disabled={loading}>Refresh</button>
              <button className="primary" onClick={() => setShowForm(true)}>New Workflow</button>
            </div>
            <DataTable
              columns={[
                { key: 'id', label: 'ID' },
                { key: 'name', label: 'Name' },
                { key: 'step_count', label: 'Steps' },
                { key: 'status', label: 'Status' },
                { key: 'created_at', label: 'Created' },
              ]}
              data={workflows}
              loading={loading}
              emptyText="No workflows yet. Create one to get started."
              onRowClick={(row) => setSelectedWorkflow(String(row.id))}
            />
          </Panel>

          {selectedWorkflow && (
            <Panel title={`Workflow #${selectedWorkflow}`} subtitle="Run or schedule this workflow">
              <div className="rowfoot" style={{ marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
                <button className="primary" onClick={() => runNow(Number(selectedWorkflow))} disabled={busy}>
                  {busy ? 'Running…' : 'Run Now'}
                </button>
                <button
                  className="ghost"
                  onClick={() => scheduleThis(Number(selectedWorkflow))}
                  disabled={busy}
                >
                  Schedule…
                </button>
                <button
                  className="ghost"
                  onClick={() => remove(Number(selectedWorkflow))}
                  disabled={busy}
                >
                  Delete
                </button>
                <button className="ghost" onClick={() => setSelectedWorkflow('')}>Close</button>
              </div>
              <div style={{ padding: 8, border: '1px solid var(--line)', borderRadius: 6, fontSize: '11px', fontFamily: 'monospace', overflow: 'auto', maxHeight: 200 }}>
                {JSON.stringify(workflows.find((w) => String(w.id) === selectedWorkflow)?.definition, null, 2)}
              </div>
            </Panel>
          )}
        </>
      )}
    </div>
  )
}
