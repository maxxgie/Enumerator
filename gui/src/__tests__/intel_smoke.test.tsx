import { describe, it, expect, vi } from 'vitest'
import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { IntelligenceScreen } from '../components/TierAScreens'

// Mock useApi
vi.mock('../hooks/useApi', () => ({
  useApi: () => ({
    platformCall: vi.fn().mockResolvedValue({ status: 'ok' }),
  }),
}))

// Mock appStore
vi.mock('../store/appStore', () => ({
  useAppStore: (selector: any) => {
    if (typeof selector === 'function') return selector({ activeProgramId: 1 })
    return { activeProgramId: 1 }
  },
}))

// Mock notifyStore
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
})
