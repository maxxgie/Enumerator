import { useEffect, useRef, useState, useCallback } from 'react'

type WebSocketMessage = {
  type: string
  data?: unknown
  timestamp?: string
  level?: 'info' | 'warn' | 'error' | 'debug'
  message?: string
}

type UseWebSocketOptions = {
  onMessage?: (message: WebSocketMessage) => void
  onConnect?: () => void
  onDisconnect?: () => void
  reconnect?: boolean
  reconnectInterval?: number
}

export function useWebSocket(url: string, options: UseWebSocketOptions = {}) {
  const { reconnect = true, reconnectInterval = 3000 } = options
  const wsRef = useRef<WebSocket | null>(null)
  const [connected, setConnected] = useState(false)
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout>>()
  const optionsRef = useRef(options)

  optionsRef.current = options

  const connect = useCallback(() => {
    if (typeof WebSocket === 'undefined') return
    try {
      const ws = new WebSocket(url)
      wsRef.current = ws

      ws.onopen = () => {
        setConnected(true)
        optionsRef.current.onConnect?.()
      }

      ws.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data)
          optionsRef.current.onMessage?.(message)
        } catch (error) {
          console.error('Failed to parse WebSocket message:', error)
        }
      }

      ws.onclose = () => {
        setConnected(false)
        optionsRef.current.onDisconnect?.()
        if (reconnect) {
          reconnectTimeoutRef.current = setTimeout(connect, reconnectInterval)
        }
      }

      ws.onerror = (error) => {
        console.error('WebSocket error:', error)
      }
    } catch (error) {
      console.error('Failed to create WebSocket connection:', error)
      if (reconnect) {
        reconnectTimeoutRef.current = setTimeout(connect, reconnectInterval)
      }
    }
  }, [url, reconnect, reconnectInterval])

  const disconnect = useCallback(() => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
    }
    if (wsRef.current) {
      wsRef.current.close()
      wsRef.current = null
    }
    setConnected(false)
  }, [])

  const send = useCallback((message: unknown) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(message))
    }
  }, [])

  useEffect(() => {
    connect()
    return () => {
      disconnect()
    }
  }, [connect, disconnect])

  return { connected, send, connect, disconnect }
}

export function useLogWebSocket() {
  const [logs, setLogs] = useState<string[]>([])
  const maxLogs = 500

  const handleMessage = useCallback((message: WebSocketMessage) => {
    if (message.type === 'log' && message.message) {
      setLogs((prev) => {
        const newLogs = [...prev, message.message!]
        if (newLogs.length > maxLogs) {
          return newLogs.slice(-maxLogs)
        }
        return newLogs
      })
    } else if (message.type === 'log_batch' && Array.isArray(message.data)) {
      const batch = message.data as string[]
      setLogs((prev) => {
        const newLogs = [...prev, ...batch]
        if (newLogs.length > maxLogs) {
          return newLogs.slice(-maxLogs)
        }
        return newLogs
      })
    }
  }, [])

  const wsProto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws'
  const wsUrl = typeof window !== 'undefined'
    ? `${wsProto}://${window.location.host}/ws`
    : 'ws://127.0.0.1:8090/ws'

  const { connected, send, connect, disconnect } = useWebSocket(
    wsUrl,
    { onMessage: handleMessage, reconnect: true }
  )

  const clearLogs = useCallback(() => {
    setLogs([])
  }, [])

  return { connected, logs, clearLogs, send, connect, disconnect }
}