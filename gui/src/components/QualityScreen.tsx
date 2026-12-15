import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function QualityScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getQuality, getAccuracy, platformCall } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [report, setReport] = useState<RowData | null>(null)
  const [accuracy, setAccuracy] = useState<RowData | null>(null)
  const [loading, setLoading] = useState(false)
  const [holdReason, setHoldReason] = useState('')
  const [holdAsset, setHoldAsset] = useState('')
  const [holdBusy, setHoldBusy] = useState(false)
  const [holdResult, setHoldResult] = useState<unknown>(null)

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

  const placeHold = async () => {
    if (activeProgramId == null) { notify('warning', 'Legal Hold', 'No project selected'); return }
    setHoldBusy(true)
    try {
      const r = await platformCall('POST', '/quality/hold', {
        body: { program_id: activeProgramId, reason: holdReason.trim(), asset_value: holdAsset.trim() || null }
      })
      setHoldResult(r)
      if (r?.status === 'error') notify('error', 'Legal Hold', r.error || 'Failed')
      else notify('success', 'Legal Hold', `Hold placed (id ${r?.result?.hold_id ?? ''})`)
    } catch (e) {
      notify('error', 'Legal Hold', (e as Error)?.message || 'Failed')
    } finally { setHoldBusy(false) }
  }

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
      <Panel title="Legal Hold" subtitle="Preserve program records (POST /quality/hold)">
        <div className="formgrid">
          <label>Reason<input value={holdReason} onChange={(e) => setHoldReason(e.target.value)} placeholder="litigation / investigation reference" /></label>
          <label>Asset value (optional)<input value={holdAsset} onChange={(e) => setHoldAsset(e.target.value)} placeholder="example.com" /></label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" disabled={holdBusy} onClick={placeHold}>Place Legal Hold</button>
        </div>
        {holdResult != null && (
          <pre style={{ marginTop: 10, whiteSpace: 'pre-wrap' }}>{JSON.stringify(holdResult && typeof holdResult === 'object' && 'result' in holdResult ? (holdResult as { result?: unknown }).result ?? holdResult : holdResult, null, 2)}</pre>
        )}
      </Panel>
    </div>
  )
}