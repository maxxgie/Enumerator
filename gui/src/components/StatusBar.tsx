import { HoverStat } from './HoverStat'

interface StatusBarProps {
  state: 'running' | 'idle' | 'paused' | 'done'
  queue: number
  workers: number
  scopeCount: number
  findingsOpen: number
  modulePath: string
  schemaVersion: number
  projectName: string
  enginesRunning: number
  findingsBySeverity?: Record<string, number>
}

export function StatusBar({
  state,
  queue,
  workers,
  scopeCount,
  findingsOpen,
  modulePath,
  schemaVersion,
  projectName,
  enginesRunning,
  findingsBySeverity,
}: StatusBarProps) {
  const now = new Date().toLocaleTimeString()

  const sevLabels = ['critical', 'high', 'medium', 'low', 'info']
  const sevValues = findingsBySeverity || {}
  const sevTooltip = sevLabels
    .map((l) => (sevValues[l] ? `${l}: ${sevValues[l]}` : ''))
    .filter((t) => t)
    .join(' | ')

  const findingsTooltipText =
    findingsOpen <= 0
      ? 'No findings'
      : sevTooltip
        ? `${findingsOpen} findings (${sevTooltip})`
        : `${findingsOpen} findings open`

  return (
    <div className="statusbar" role="status" aria-live="polite">
      <span>
        <span className={`dot ${state === 'running' ? 'busy' : ''}`} />
        <b>{state.charAt(0).toUpperCase() + state.slice(1)}</b>
      </span>
      <span>Project: <b>{projectName || '—'}</b></span>
      <span>Targets: <b>{scopeCount}</b></span>
      <span>Engines: <b>{enginesRunning}</b></span>
      <HoverStat label="Workers" value={workers} tooltip={workers > 0 ? `Running jobs: ${workers}` : undefined} />
      <HoverStat label="Findings" value={findingsOpen} tooltip={findingsTooltipText} />
      <span className="grow">{modulePath}</span>
      <span>Queue: <b>{queue}</b></span>
      <span>Schema: <b>v{schemaVersion > 0 ? schemaVersion : '—'}</b></span>
      <span>{now}</span>
    </div>
  )
}