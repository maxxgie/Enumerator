import { useEffect, useState } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'

interface HistoryDialogProps {
  onClose: () => void
}

type RowData = Record<string, unknown>

export function HistoryDialog({ onClose }: HistoryDialogProps) {
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const activeProgramName = useAppStore((s) => s.activeProgramName)
  const { getProgramHistory } = useApi()
  const [rows, setRows] = useState<RowData[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    if (activeProgramId == null) { setLoading(false); return }
    getProgramHistory(activeProgramId)
      .then((r) => { if (!cancelled) setRows(r) })
      .catch(() => { if (!cancelled) setRows([]) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [activeProgramId, getProgramHistory])

  return (
    <div className="backdrop" onClick={onClose}>
      <div className="dialog" style={{ maxWidth: '760px', maxHeight: '70vh' }} onClick={(e) => e.stopPropagation()}>
        <div className="dialog-h">
          <span>History — {activeProgramName || 'No project'}</span>
          <span className="x" onClick={onClose}>×</span>
        </div>
        <div className="dialog-b" style={{ padding: 0, overflow: 'auto' }}>
          {loading ? (
            <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>Loading…</div>
          ) : rows.length === 0 ? (
            <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)' }}>No history for this project yet.</div>
          ) : (
            <table className="data-table" style={{ width: '100%' }}>
              <thead>
                <tr>{Object.keys(rows[0]).map((k) => <th key={k}>{k}</th>)}</tr>
              </thead>
              <tbody>
                {rows.map((r, i) => (
                  <tr key={i}>{Object.values(r).map((v, j) => <td key={j}>{v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v)}</td>)}</tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  )
}