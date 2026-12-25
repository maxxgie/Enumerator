
import { ModuleScreen } from './ModuleScreen'

interface Props {
  moduleId: string
  subtabId?: string
  onClose: () => void
}

export function ComparisonView({ moduleId, subtabId, onClose }: Props) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', borderBottom: '1px solid var(--line)' }}>
        <strong>Comparison View — {moduleId}</strong>
        <button type="button" onClick={onClose} style={{ fontSize: 12, padding: '2px 8px' }}>Close</button>
      </div>
      <div style={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
        <div style={{ flex: 1, borderRight: '1px solid var(--line)', overflow: 'auto', padding: 8 }}>
          <div style={{ marginBottom: 8, fontSize: 12, color: 'var(--muted)' }}>Left panel</div>
          <ModuleScreen moduleId={moduleId} subtabId={subtabId} mainTabId="comparison" refreshKey={0} instanceId="left" />
        </div>
        <div style={{ flex: 1, overflow: 'auto', padding: 8 }}>
          <div style={{ marginBottom: 8, fontSize: 12, color: 'var(--muted)' }}>Right panel</div>
          <ModuleScreen moduleId={moduleId} subtabId={subtabId} mainTabId="comparison" refreshKey={0} instanceId="right" />
        </div>
      </div>
    </div>
  )
}