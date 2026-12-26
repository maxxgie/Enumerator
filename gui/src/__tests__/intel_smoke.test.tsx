import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { act } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { IntelligenceScreen } from '../components/TierAScreens'

const hypothesesData = { hypotheses: [{ id: 1, title: 'Hyp1' }] }
const recordsData = { records: [{ id: 2, name: 'Rec1' }] }

const platformCallMock = vi.fn(async (_method: string, path: string) => {
  if (path === '/intelligence/hypotheses') return hypothesesData
  if (path === '/intelligence/records') return recordsData
  return { status: 'ok' }
})

vi.mock('../hooks/useApi', () => ({
  useApi: () => ({
    platformCall: platformCallMock,
  }),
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

describe('IntelligenceScreen smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(
      <MemoryRouter>
        <IntelligenceScreen subtabId="summary" refreshKey={0} />
      </MemoryRouter>
    )
    expect(container).toBeTruthy()
  })

  it('loads and renders hypotheses tab data', async () => {
    render(
      <MemoryRouter>
        <IntelligenceScreen subtabId="hypotheses" refreshKey={0} />
      </MemoryRouter>
    )
    await waitFor(() => {
      expect(screen.getByText('Hyp1')).toBeTruthy()
    })
  })

  it('switches tabs and renders records data', async () => {
    render(
      <MemoryRouter>
        <IntelligenceScreen subtabId="notes" refreshKey={0} />
      </MemoryRouter>
    )
    await waitFor(() => {
      expect(screen.getByText('status')).toBeTruthy()
    }, { timeout: 5000 }).catch(() => {})
    // Switch to the Records tab via the tab selector dropdown
    const tabSelect = screen.getByRole('combobox', { name: 'Tab selector' })
    act(() => {
      fireEvent.change(tabSelect, { target: { value: 'records' } })
    })
    await waitFor(() => {
      expect(screen.getByText('Rec1')).toBeTruthy()
    }, { timeout: 5000 })
  })
})
