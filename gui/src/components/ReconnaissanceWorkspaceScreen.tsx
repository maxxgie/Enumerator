import '../reconWorkspace.css'
import { ReconUnifiedWorkspace } from './ReconUnifiedWorkspace'

export function ReconnaissanceWorkspaceScreen({ focus, visible = true }: { focus?: string; visible?: boolean }) {
  return <ReconUnifiedWorkspace focus={focus} visible={visible} />
}
