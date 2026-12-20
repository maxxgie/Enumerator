import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function EvidenceScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getEvidence, getEvidenceItem } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const { notify } = useNotifyStore()
  const [rows, setRows] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<RowData | null>(null)
  const [detailBusy, setDetailBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getEvidence(activeProgramId ?? undefined)
      setRows(Array.isArray(r?.evidence) ? r.evidence : [])
    } catch { setRows([]) } finally { setLoading(false) }
  }, [getEvidence, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const openDetail = async (id: number) => {
    setDetailBusy(true)
    try {
      const r = await getEvidenceItem(id, activeProgramId ?? undefined)
      setSelected(r?.evidence ?? r)
    } catch (e) {
      notify('error', 'Evidence', (e as Error)?.message || 'Failed to load evidence')
    } finally {
      setDetailBusy(false)
    }
  }

  return (
    <div>
      <PageHeader title="Evidence Quality" description="Stored evidence integrity and provenance."
        meta={<div>Items: {rows.length}</div>} />
      <Panel title="Integrity">
        <DataTable columns={[{ key: 'id', label: 'ID' }, { key: 'kind', label: 'Kind' }, { key: 'tag', label: 'Tag' }, { key: 'sha256', label: 'SHA-256' }, { key: 'actions', label: '' }]}
          data={rows.map((r) => ({ ...r, actions: <button className="ghost" onClick={() => openDetail(Number(r.id))} disabled={detailBusy}>View</button> }))} loading={loading} />
      </Panel>
      {selected != null && (
        <Panel title={`Evidence #${String(selected.id ?? '')}`}>
          <pre className="evidence-detail" style={{ whiteSpace: 'pre-wrap' }}>{JSON.stringify(selected, null, 2)}</pre>
        </Panel>
      )}
    </div>
  )
}