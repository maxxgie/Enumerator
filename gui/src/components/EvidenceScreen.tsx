import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

export function EvidenceScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getEvidence } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [rows, setRows] = useState<any[]>([])
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getEvidence(activeProgramId ?? undefined)
      setRows(Array.isArray(r?.evidence) ? r.evidence : [])
    } catch { setRows([]) } finally { setLoading(false) }
  }, [getEvidence, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  return (
    <div>
      <PageHeader title="Evidence Quality" description="Stored evidence integrity and provenance."
        meta={<div>Items: {rows.length}</div>} />
      <Panel title="Integrity">
        <DataTable columns={[{ key: 'id', label: 'ID' }, { key: 'kind', label: 'Kind' }, { key: 'tag', label: 'Tag' }, { key: 'sha256', label: 'SHA-256' }]}
          data={rows} loading={loading} />
      </Panel>
    </div>
  )
}