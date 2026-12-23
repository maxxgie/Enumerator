import { useEffect, useState } from 'react'
import { useWebSocket } from '../hooks/useWebSocket'

type ProgressState = {
  stage: string
  task: string | null
  engine: string | null
  startedAt: number
  lastAt: number
}

export function ReconProgress() {
  const [progress, setProgress] = useState<ProgressState | null>(null)
  const [now, setNow] = useState(Date.now())

  const wsProto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws'
  const wsUrl = typeof window !== 'undefined'
    ? `${wsProto}://${window.location.host}/ws`
    : 'ws://127.0.0.1:8090/ws'

  useWebSocket(wsUrl, {
    onMessage: (msg) => {
      if (msg.type === 'recon_progress' && msg.data) {
        const d = msg.data as Record<string, unknown>
        setProgress((prev) => {
          const ts = Date.now()
          if (!prev) {
            return {
              stage: String(d.stage ?? ''),
              task: d.task ? String(d.task) : null,
              engine: d.engine ? String(d.engine) : null,
              startedAt: ts,
              lastAt: ts,
            }
          }
          return {
            stage: String(d.stage ?? prev.stage),
            task: d.task ? String(d.task) : prev.task,
            engine: d.engine ? String(d.engine) : prev.engine,
            startedAt: prev.startedAt,
            lastAt: ts,
          }
        })
      } else if ((msg.type === 'job' || msg.type === 'task') && msg.data) {
        const d = msg.data as Record<string, unknown>
        if (d.status === 'done' || d.status === 'failed' || d.status === 'completed') {
          setProgress(null)
        }
      }
    },
    reconnect: true,
  })

  useEffect(() => {
    if (!progress) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [progress])

  if (!progress) return null
  if (now - progress.lastAt > 30000) return null

  const elapsed = Math.max(0, Math.round((now - progress.startedAt) / 1000))
  const mm = Math.floor(elapsed / 60)
  const ss = elapsed % 60

  return (
    <div className="recon-progress">
      <div className="recon-progress-bar" />
      <span className="recon-progress-stage">{progress.stage.replace('task.', '')}</span>
      {progress.engine && <span className="recon-progress-engine">· {progress.engine}</span>}
      <span className="recon-progress-eta">{mm}:{ss.toString().padStart(2, '0')}</span>
    </div>
  )
}
