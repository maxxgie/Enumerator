import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { IntelligenceScreen } from '../components/TierAScreens'
import { act } from '@testing-library/react'

const platformCallMock = vi.fn(async (method: string, path: string) => {
  console.log('platformCall called with:', path)
  if (path === '/intelligence/hypotheses') return { hypotheses: [{ id: 1, title: 'Hyp1' }] }
  if (path === '/intelligence/records') return { records: [{ id: 2, name: 'Rec1' }] }
  return { status: 'ok' }
})

vi.mock('../hooks/useApi', () => ({
  useApi: () => ({ platformCall: platformCallMock }),
}))

vi.mock('../store/appStore', () => ({
  useAppStore: (selector: any) => {
    if (typeof selector === 'function') return selector({ activeProgramId: 1 })
    return { activeProgramId: 1 }
  },
}))

vi.mock('../store/notifyStore', () => ({
  useNotifyStore: () => ({ notify: vi.fn() }),
}))

describe('Debug', () => {
  it('debug tab switch', async () => {
    render(
      <MemoryRouter>
        <IntelligenceScreen subtabId="hypotheses" refreshKey={0} />
      </MemoryRouter>
    )
    await waitFor(() => expect(screen.getByText('Hyp1')).toBeTruthy())
    console.log('Before click, platformCall calls:', platformCallMock.mock.calls.length)
    const recordsTabs = screen.getAllByText('Records')
    console.log('Found Records elements:', recordsTabs.length)
    act(() => {
      fireEvent.click(recordsTabs[recordsTabs.length - 1])
    })
    console.log('After click, waiting...')
    await new Promise(r => setTimeout(r, 2000))
    console.log('After wait, platformCall calls:', platformCallMock.mock.calls.length)
    console.log('Last call:', platformCallMock.mock.calls[platformCallMock.mock.calls.length - 1])
  })
})
