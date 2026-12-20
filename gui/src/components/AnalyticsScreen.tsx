import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

function flatten(obj: unknown, prefix = ''): Array<{ key: string; label: string; value: unknown }> {
  const out: Array<{ key: string; label: string; value: unknown }> = []
  if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
    for (const [k, v] of Object.entries(obj)) {
      const key = prefix ? `${prefix}.${k}` : k
      if (v && typeof v === 'object' && !Array.isArray(v)) out.push(...flatten(v, key))
      else out.push({ key, label: key, value: Array.isArray(v) ? v.length : v })
    }
  }
  return out
}

export function AnalyticsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getAnalytics } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [rows, setRows] = useState<Array<{ key: string; label: string; value: unknown }>>([])
  const [metric, setMetric] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [trend, setTrend] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getAnalytics(activeProgramId ?? undefined, undefined, start.trim() || undefined, end.trim() || undefined)
      if (r?.status === 'ok') setRows(flatten(r.analytics))
      else setRows([])
    } catch { setRows([]) } finally { setLoading(false) }
  }, [getAnalytics, activeProgramId, start, end])

  useEffect(() => { load() }, [load, refreshKey])

  const runTrend = async () => {
    if (!metric.trim()) return
    try {
      const r = await getAnalytics(activeProgramId ?? undefined, metric.trim(), start.trim() || undefined, end.trim() || undefined)
      if (r?.status === 'ok') { setTrend(r.analytics); notify('info', 'Analytics', `Trend: ${metric}`) }
      else notify('error', 'Analytics', r?.error || 'Failed')
    } catch (e) { notify('error', 'Analytics', (e as Error)?.message || 'Failed') }
  }

  return (
    <div>
      <PageHeader title="Analytics" description="Program metrics and trend analysis." meta={<div>Metrics: {rows.length}</div>} />
      <Panel title="Trend">
        <div className="formgrid">
          <label>Metric
            <input value={metric} onChange={(e) => setMetric(e.target.value)} placeholder="metric name (e.g. findings)" />
          </label>
          <label>Start (optional, ISO date)
            <input value={start} onChange={(e) => setStart(e.target.value)} placeholder="2026-01-01" />
          </label>
          <label>End (optional, ISO date)
            <input value={end} onChange={(e) => setEnd(e.target.value)} placeholder="2026-12-31" />
          </label>
        </div>
        <div className="rowfoot" style={{ gap: 10, marginTop: 10 }}>
          <button className="primary" onClick={runTrend}>Get Trend</button>
        </div>
        {trend != null && <pre className="jsont">{JSON.stringify(trend, null, 2)}</pre>}
      </Panel>
      <div className="section-title">Summary</div>
      <DataTable columns={[{ key: 'label', label: 'Metric' }, { key: 'value', label: 'Value' }]} data={rows} loading={loading} />
    </div>
  )
}