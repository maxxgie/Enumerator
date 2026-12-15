import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function AttackPathScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getAttackPath } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [graph, setGraph] = useState<RowData | null>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try { const r = await getAttackPath(activeProgramId ?? undefined); setGraph(r?.status === 'ok' ? r : null) }
    catch { setGraph(null) } finally { setLoading(false) }
  }, [getAttackPath, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : []
  const paths = Array.isArray(graph?.paths) ? graph.paths : []

  return (
    <div>
      <PageHeader title="Attack Paths" description="Correlated exploitation chains across findings and candidates."
        meta={<><div>Nodes: {nodes.length}</div><div>Paths: {paths.length}</div></>} />
      <div className="section-title">Ranked Paths</div>
      <DataTable columns={[{ key: 'label', label: 'Node' }, { key: 'severity', label: 'Severity' }, { key: 'score', label: 'Score' }]} data={paths} loading={loading} />
      <div className="section-title">Nodes</div>
      <DataTable columns={[{ key: 'label', label: 'Label' }, { key: 'kind', label: 'Kind' }, { key: 'severity', label: 'Severity' }, { key: 'location', label: 'Location' }]} data={nodes} loading={loading} />
    </div>
  )
}