import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

export function QualityScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQuality } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [report, setReport] = useState<any>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { const r = await getQuality(activeProgramId ?? undefined); setReport(r?.status === 'ok' ? r.quality : null) }
    catch { setReport(null) } finally { setLoading(false) }
  }, [getQuality, activeProgramId])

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
    </div>
  )
}