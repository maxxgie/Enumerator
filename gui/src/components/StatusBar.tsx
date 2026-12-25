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
}: StatusBarProps) {
  const now = new Date().toLocaleTimeString()

  return (
    <div className="statusbar" role="status" aria-live="polite">
      <span>
        <span className={`dot ${state === 'running' ? 'busy' : ''}`} />
        <b>{state.charAt(0).toUpperCase() + state.slice(1)}</b>
      </span>
      <span>Project: <b>{projectName || '—'}</b></span>
      <span>Targets: <b>{scopeCount}</b></span>
      <span>Engines: <b>{enginesRunning}</b></span>
      <span>Workers: <b>{workers}</b></span>
      <span>Findings: <b>{findingsOpen}</b> open</span>
      <span className="grow">{modulePath}</span>
      <span>Queue: <b>{queue}</b></span>
      <span>Schema: <b>v{schemaVersion > 0 ? schemaVersion : '—'}</b></span>
      <span>{now}</span>
    </div>
  )
}