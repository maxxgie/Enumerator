import { useCallback, useState } from 'react'
import { useWebSocket } from './useWebSocket'

export interface ExecutionEvent {
  run_id: string
  engine_id: string
  sequence: number
  timestamp?: string
  kind: string
  data?: Record<string, unknown>
}

/**
 * Subscribe to buffered scheduler events from the backend execution bus.
 *
 * The backend sends each event on the GUI WebSocket as
 * `{"type": "execution_event", "data": {...}}`.
 */
export function useExecutionEvents(maxEvents = 300) {
  const [events, setEvents] = useState<ExecutionEvent[]>([])

  const handleMessage = useCallback(
    (message: { type: string; data?: unknown }) => {
      if (message.type !== 'execution_event') return
      const raw = message.data
      if (!raw || typeof raw !== 'object') return
      const event = raw as ExecutionEvent
      if (typeof event.run_id !== 'string' || typeof event.sequence !== 'number') {
        return
      }
      setEvents((prev) => {
        // Replay after reconnect can repeat events already seen; keep one copy.
        if (prev.some((e) => e.run_id === event.run_id && e.sequence === event.sequence)) {
          return prev
        }
        const next = [...prev, event]
        return next.length > maxEvents ? next.slice(-maxEvents) : next
      })
    },
    [maxEvents]
  )

  const wsProto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws'
  const wsUrl = typeof window !== 'undefined'
    ? `${wsProto}://${window.location.host}/ws`
    : 'ws://127.0.0.1:8090/ws'

  const { connected } = useWebSocket(wsUrl, {
    onMessage: handleMessage,
    reconnect: true,
  })

  const clear = useCallback(() => setEvents([]), [])

  return { connected, events, clear }
}
