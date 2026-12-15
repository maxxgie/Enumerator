import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function ValidateScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getValidate, runValidate } = useApi()
  const { notify } = useNotifyStore()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [candidates, setCandidates] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getValidate(activeProgramId ?? undefined)
      const list = Array.isArray(r?.candidates) ? r.candidates : (r?.candidates?.candidates ?? [])
      setCandidates(Array.isArray(list) ? list : [])
    } catch { setCandidates([]) } finally { setLoading(false) }
  }, [getValidate, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  const run = async (id: number) => {
    setBusyId(id)
    try {
      const r = await runValidate({ program_id: activeProgramId ?? undefined, candidate_id: id })
      if (r?.status === 'ok') { notify('success', 'Validation', `Validated candidate #${id}`); await load() }
      else notify('error', 'Validation', r?.error || 'Failed')
    } catch (e) { notify('error', 'Validation', (e as Error)?.message || 'Failed') } finally { setBusyId(null) }
  }

  return (
    <div>
      <PageHeader title="Validation" description="Validate candidate findings."
        meta={<div>Candidates: {candidates.length}</div>} />
      <DataTable
        columns={[
          { key: 'id', label: 'ID' }, { key: 'title', label: 'Title' },
          { key: 'status', label: 'Status' },
          { key: 'actions', label: '' }
        ]}
        data={candidates.map((c) => ({ ...c, actions: <button className="ghost" onClick={() => run(Number(c.id))} disabled={busyId === Number(c.id)}>{busyId === Number(c.id) ? 'Running…' : 'Validate'}</button> }))}
        loading={loading}
      />
    </div>
  )
}