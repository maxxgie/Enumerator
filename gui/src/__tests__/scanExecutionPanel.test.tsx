import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, act } from '@testing-library/react'
import { ScanMiniPlayer } from '../components/ScanMiniPlayer'

class FakeWebSocket {
  static OPEN = 1
  static instances: FakeWebSocket[] = []
  url: string
  readyState = FakeWebSocket.OPEN
  onopen: ((ev?: unknown) => void) | null = null
  onmessage: ((ev: { data: string }) => void) | null = null
  onclose: ((ev?: unknown) => void) | null = null
  onerror: ((ev?: unknown) => void) | null = null
  constructor(url: string) {
    this.url = url
    FakeWebSocket.instances.push(this)
    setTimeout(() => this.onopen?.({}), 0)
  }
  send() { /* not used */ }
  close() { this.onclose?.({}) }

  emit(message: unknown) {
    this.onmessage?.({ data: JSON.stringify(message) })
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
  FakeWebSocket.instances = []
})

describe('ScanMiniPlayer live execution events', () => {
  it('subscribes to the execution bus and shows status and output lines', async () => {
    vi.stubGlobal('WebSocket', FakeWebSocket)
    render(<ScanMiniPlayer />)

    expect(FakeWebSocket.instances.length).toBeGreaterThan(0)
    const ws = FakeWebSocket.instances[0]
    expect(ws.url).toContain('/ws')

    await act(async () => {
      ws.onopen?.({})
    })
    await act(async () => {
      ws.emit({
        type: 'execution_event',
        data: {
          run_id: 'run-1',
          engine_id: 'testssl',
          sequence: 0,
          kind: 'status',
          data: { lifecycle: 'started', status: 'running' },
        },
      })
      ws.emit({
        type: 'execution_event',
        data: {
          run_id: 'run-1',
          engine_id: 'testssl',
          sequence: 1,
          kind: 'stream',
          data: { channel: 'stdout', line: 'VULNERABLE: TLS 1.0 supported' },
        },
      })
    })

    expect(screen.getByTestId('live-scan-panel')).toBeTruthy()
    expect(screen.getByTestId('live-engine-statuses').textContent).toContain('testssl: started')
    expect(screen.getByText(/● live/)).toBeTruthy()
    const log = screen.getByRole('log', { name: /live scan output/i })
    expect(log.textContent).toContain('[testssl] [stdout] VULNERABLE: TLS 1.0 supported')
  })

  it('marks the run complete when a final status arrives', async () => {
    vi.stubGlobal('WebSocket', FakeWebSocket)
    render(<ScanMiniPlayer />)
    const ws = FakeWebSocket.instances[0]
    await act(async () => {
      ws.onopen?.({})
      ws.emit({
        type: 'execution_event',
        data: {
          run_id: 'run-2',
          engine_id: 'testssl',
          sequence: 0,
          kind: 'status',
          data: { lifecycle: 'started' },
        },
      })
      ws.emit({
        type: 'execution_event',
        data: {
          run_id: 'run-2',
          engine_id: 'testssl',
          sequence: 1,
          kind: 'status',
          data: { lifecycle: 'completed', final: true },
        },
      })
    })
    expect(screen.getByTestId('live-engine-statuses').textContent).toContain('testssl: completed')
  })
})
