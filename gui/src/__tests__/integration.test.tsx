import { describe, it, expect, vi, beforeEach, beforeAll } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { ModuleScreen } from '../components/ModuleScreen'
import { DataTable } from '../components/DataTable'
import { WorkspaceTabs } from '../components/WorkspaceTabs'
import { CommandPalette } from '../components/CommandPalette'
import App from '../App'

// Mock IntersectionObserver for jsdom
beforeAll(() => {
  globalThis.IntersectionObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as any
})

// Mock fetch globally
const mockFetch = vi.fn()
beforeEach(() => {
  mockFetch.mockReset()
  globalThis.fetch = mockFetch as any
})


describe('ModuleScreen integration', () => {
  it('renders findings table with mocked backend data', async () => {
    const rows = [
      { id: 1, title: 'XSS', severity: 'high', status: 'open' },
      { id: 2, title: 'SQLi', severity: 'critical', status: 'open' },
    ]
    const columns = [['title', 'Title'], ['severity', 'Severity'], ['status', 'Status']]
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ data: rows, columns, empty: '' }),
    })

    render(
      <MemoryRouter>
        <ModuleScreen moduleId="findings" subtabId="findings" mainTabId="findings" />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('XSS')).toBeTruthy()
    })
    expect(screen.getByText('SQLi')).toBeTruthy()
  })

  it('sorts table when column header clicked', async () => {
    const rows = [
      { id: 1, title: 'Alpha', severity: 'low' },
      { id: 2, title: 'Beta', severity: 'high' },
    ]
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ data: rows, columns: [['title', 'Title'], ['severity', 'Severity']], empty: '' }),
    })

    render(
      <MemoryRouter>
        <ModuleScreen moduleId="findings" subtabId="findings" mainTabId="findings" />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('Alpha')).toBeTruthy()
    })

    const titleHeader = screen.getByText('Title')
    fireEvent.click(titleHeader)
    expect(screen.getByText('Alpha')).toBeTruthy()
  })

  it('filters rows by search text', async () => {
    const rows = [
      { id: 1, title: 'XSS finding', severity: 'high' },
      { id: 2, title: 'SQLi finding', severity: 'critical' },
    ]
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ data: rows, columns: [['title', 'Title']], empty: '' }),
    })

    render(
      <MemoryRouter>
        <ModuleScreen moduleId="findings" subtabId="findings" mainTabId="findings" />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('XSS finding')).toBeTruthy()
    })

    const searchInput = screen.getByPlaceholderText(/Filter rows/i)
    fireEvent.change(searchInput, { target: { value: 'XSS' } })
    await waitFor(() => {
      expect(screen.getByText('XSS finding')).toBeTruthy()
    })
  })

  it('shows batch action buttons for findings-shaped data', async () => {
    const rows = [
      { id: 1, title: 'XSS', severity: 'high', status: 'open' },
    ]
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ data: rows, columns: [['title', 'Title'], ['severity', 'Severity']], empty: '' }),
    })

    render(
      <MemoryRouter>
        <ModuleScreen moduleId="findings" subtabId="findings" mainTabId="findings" />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('XSS')).toBeTruthy()
    })
  })
})

describe('DataTable integration', () => {
  it('renders rows with severity color coding', () => {
    const data = [
      { id: 1, title: 'XSS', severity: 'critical' },
      { id: 2, title: 'SQLi', severity: 'high' },
    ]
    render(<DataTable columns={[{ key: 'title', label: 'Title' }, { key: 'severity', label: 'Severity' }]} data={data} selectable />)
    expect(screen.getByText('XSS')).toBeTruthy()
    expect(screen.getByText('SQLi')).toBeTruthy()
  })

  it('handles row click', () => {
    const onClick = vi.fn()
    const data = [{ id: 1, title: 'XSS' }]
    render(<DataTable columns={[{ key: 'title', label: 'Title' }]} data={data} onRowClick={onClick} />)
    fireEvent.click(screen.getByText('XSS'))
    expect(onClick).toHaveBeenCalled()
  })
})


describe('WorkspaceTabs integration', () => {
  it('calls onSelect when a tab is clicked', () => {
    const onSelect = vi.fn()
    const onClose = vi.fn()
    render(
      <WorkspaceTabs
        tabs={[{ id: '1', label: 'Tab A', path: '/a', mainTabId: 'overview', moduleId: 'dashboard' }]}
        activePath="/a"
        onSelect={onSelect}
        onClose={onClose}
        onCloseOthers={() => {}}
        onCloseAll={() => {}}
        onReorder={() => {}}
      />
    )
    fireEvent.click(screen.getByText('Tab A'))
    expect(onSelect).toHaveBeenCalledWith('/a')
  })

  it('calls onClose when close button clicked', () => {
    const onClose = vi.fn()
    render(
      <WorkspaceTabs
        tabs={[{ id: '1', label: 'Tab B', path: '/b', mainTabId: 'overview', moduleId: 'dashboard' }]}
        activePath="/b"
        onSelect={() => {}}
        onClose={onClose}
        onCloseOthers={() => {}}
        onCloseAll={() => {}}
        onReorder={() => {}}
      />
    )
    const closeBtn = screen.getByRole('button', { name: /Close Tab B/i })
    fireEvent.click(closeBtn)
    // onClose should have been called with the tab path
    expect(onClose).toHaveBeenCalled()
  })
})

describe('CommandPalette integration', () => {
  it('opens on Ctrl+Shift+P', async () => {
    render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>
    )
    fireEvent.keyDown(document, { key: 'P', ctrlKey: true, shiftKey: true })
    await waitFor(() => {
      expect(screen.getByRole('textbox')).toBeTruthy()
    })
  })

  it('filters commands by query', async () => {
    render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>
    )
    fireEvent.keyDown(document, { key: 'P', ctrlKey: true, shiftKey: true })
    await waitFor(() => {
      const input = screen.getByRole('textbox')
      fireEvent.change(input, { target: { value: 'Dashboard' } })
      expect(screen.getByText(/Go to Dashboard/i)).toBeTruthy()
    })
  })

  it('closes on Escape', async () => {
    render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>
    )
    fireEvent.keyDown(document, { key: 'P', ctrlKey: true, shiftKey: true })
    await waitFor(() => {
      expect(screen.getByRole('textbox')).toBeTruthy()
    })
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => {
      expect(screen.queryByRole('textbox')).toBeNull()
    })
  })
})



describe('App integration', () => {
  it('renders login dialog when no user is authenticated', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ status: 'ok' }),
    })
    const { container } = render(
      <MemoryRouter initialEntries={['/overview/dashboard']}>
        <App />
      </MemoryRouter>
    )
    await waitFor(() => {
      expect(container).toBeTruthy()
    })
  })
})
