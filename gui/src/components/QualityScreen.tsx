import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

export function QualityScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQuality, getAccuracy } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [report, setReport] = useState<any>(null)
  const [accuracy, setAccuracy] = useState<any>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { const r = await getQuality(activeProgramId ?? undefined); setReport(r?.status === 'ok' ? r.quality : null) }
    catch { setReport(null) }
    try { const a = await getAccuracy(activeProgramId ?? undefined); setAccuracy(a?.status === 'ok' ? a : null) }
    catch { setAccuracy(null) } finally { setLoading(false) }
  }, [getQuality, getAccuracy, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const issues = Array.isArray(report?.issues) ? report.issues
    : Array.isArray(report?.findings) ? report.findings : []

  return (
    <div>
      <PageHeader title="Quality" description="Security quality audit of program findings."
        meta={<div>Issues: {issues.length}</div>} />
      {report && typeof report === 'object' && (
        <Panel title="Summary">
          <DataTable columns={[{ key: 'label', label: 'Field' }, { key: 'value', label: 'Value' }]}
            data={Object.entries(report).filter(([, v]) => typeof v !== 'object').map(([k, v]) => ({ label: k, value: v }))} loading={false} />
        </Panel>
      )}
      <div className="section-title">Issues</div>
      <DataTable columns={[{ key: 'title', label: 'Title' }, { key: 'severity', label: 'Severity' }, { key: 'status', label: 'Status' }]} data={issues} loading={loading} />
      {Array.isArray(accuracy?.controls) && accuracy.controls.length > 0 && (
        <Panel title="Accuracy / False-Positive Controls">
          <DataTable columns={[{ key: 'area', label: 'Area' }, { key: 'control', label: 'Control' }, { key: 'status', label: 'Status' }, { key: 'detail', label: 'Detail' }]}
            data={accuracy.controls} loading={false} />
        </Panel>
      )}
    </div>
  )
}