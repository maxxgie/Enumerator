import { ProgramManager } from './ProgramManager'
import { ScopeRulesManager } from './ScopeRulesManager'

interface ScopeEditorProps {
  onRefresh?: () => void
}

export function ScopeEditor({ onRefresh }: ScopeEditorProps) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ProgramManager onRefresh={onRefresh} />
      <ScopeRulesManager onRefresh={onRefresh} />
    </div>
  )
}
