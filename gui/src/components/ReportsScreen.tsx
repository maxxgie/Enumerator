import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

const KINDS = [
  { value: 'asset', label: 'Asset Intelligence' },
  { value: 'parameter', label: 'Parameter Intelligence' },
  { value: 'http', label: 'HTTP Analysis' },
  { value: 'js', label: 'JavaScript Analysis' }
]

export function ReportsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { listReports, generateReport } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const activeProgramName = useAppStore((s) => s.activeProgramName)
  const [reports, setReports] = useState<RowData[]>([])
  const [reportMeta, setReportMeta] = useState<RowData[]>([])
  const [findingReports, setFindingReports] = useState<RowData[]>([])
  const [kind, setKind] = useState('asset')
  const [generating, setGenerating] = useState(false)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await listReports()
      if (r?.status === 'ok') {
        setReports(Array.isArray(r.reports) ? r.reports : [])
        setReportMeta(Array.isArray(r.report_meta) ? r.report_meta : [])
        setFindingReports(Array.isArray(r.finding_reports) ? r.finding_reports : [])
      } else {
        setReports([]); setReportMeta([]); setFindingReports([])
      }
    } catch {
      setReports([]); setReportMeta([]); setFindingReports([])
    } finally {
      setLoading(false)
    }
  }, [listReports])

  useEffect(() => { load() }, [load, refreshKey])

  const handleGenerate = async () => {
    if (activeProgramId == null) { notify('warning', 'Generate', 'No project selected'); return }
    setGenerating(true)
    try {
      const res = await generateReport({ program_id: activeProgramId, kind })
      if (res?.status === 'ok') {
        notify('success', 'Generate', `Generated ${kind} report for ${activeProgramName || 'project'}`)
        await load()
      } else {
        notify('error', 'Generate', res?.error || 'Report generation failed')
      }
    } catch (e) {
      notify('error', 'Generate', (e as Error)?.message || 'Report generation failed')
    } finally {
      setGenerating(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Reports"
        description="Generate and review reports from existing scan data."
        meta={<>
          <div>Program: {activeProgramName || '—'}</div>
          <div>Reports: {reports.length + reportMeta.length + findingReports.length}</div>
        </>}
      />

      <Panel title="Generate Report" subtitle="Uses the existing report builders">
        <div className="rowfoot" style={{ gap: 12, alignItems: 'center' }}>
          <label style={{ fontSize: 12 }}>Type</label>
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            {KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>
          <button className="primary" onClick={handleGenerate} disabled={generating}>
            {generating ? 'Generating…' : 'Generate'}
          </button>
        </div>
      </Panel>

      <div className="section-title">Generated Reports</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'path', label: 'Path' },
          { key: 'fmt', label: 'Format' },
          { key: 'status', label: 'Status' },
          { key: 'signed', label: 'Signed' },
          { key: 'created_at', label: 'Created' }
        ]}
        data={reportMeta}
        loading={loading}
      />

      <div className="section-title">Scan Reports</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'scan_id', label: 'Scan' },
          { key: 'path', label: 'Path' },
          { key: 'format', label: 'Format' },
          { key: 'created_at', label: 'Created' }
        ]}
        data={reports}
        loading={loading}
      />

      <div className="section-title">Finding Reports</div>
      <DataTable
        columns={[
          { key: 'id', label: 'ID' },
          { key: 'finding_id', label: 'Finding' },
          { key: 'path', label: 'Path' },
          { key: 'format', label: 'Format' },
          { key: 'created_at', label: 'Created' }
        ]}
        data={findingReports}
        loading={loading}
      />
    </div>
  )
}