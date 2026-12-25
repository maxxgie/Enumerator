import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { WorkspaceTabs } from '../components/WorkspaceTabs'
import { DockLayout } from '../components/DockLayout'
import { CommandPalette } from '../components/CommandPalette'
import { StatusBar } from '../components/StatusBar'
import { DataTable } from '../components/DataTable'
import { ScanMiniPlayer } from '../components/ScanMiniPlayer'
import { ReportBuilder } from '../components/ReportBuilder'
import { BookmarksDialog } from '../components/BookmarksDialog'

describe('WorkspaceTabs smoke', () => {
  it('renders without crashing with empty tabs', () => {
    const { container } = render(
      <WorkspaceTabs tabs={[]} activePath="/" onSelect={() => {}} onClose={() => {}} onCloseOthers={() => {}} onCloseAll={() => {}} onReorder={() => {}} />
    )
    expect(container).toBeTruthy()
  })

  it('renders tabs when provided', () => {
    render(
      <WorkspaceTabs
        tabs={[{ id: '1', label: 'Tab 1', path: '/a', mainTabId: 'overview', moduleId: 'dashboard' }]}
        activePath="/a"
        onSelect={() => {}}
        onClose={() => {}}
        onCloseOthers={() => {}}
        onCloseAll={() => {}}
        onReorder={() => {}}
      />
    )
    expect(screen.getByText('Tab 1')).toBeTruthy()
  })
})

describe('DockLayout smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(
      <DockLayout panels={{}} centerContent={<div>content</div>} />
    )
    expect(container).toBeTruthy()
  })
})

describe('CommandPalette smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>
    )
    expect(container).toBeTruthy()
  })
})

describe('StatusBar smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(
      <StatusBar state="idle" queue={0} workers={0} scopeCount={0} findingsOpen={0} modulePath="test" schemaVersion={1} projectName="proj" enginesRunning={0} />
    )
    expect(container).toBeTruthy()
  })
})

describe('DataTable smoke', () => {
  it('renders empty state', () => {
    render(<DataTable columns={[{ key: 'a', label: 'A' }]} data={[]} />)
    expect(screen.getByText('No data available')).toBeTruthy()
  })

  it('renders rows', () => {
    render(<DataTable columns={[{ key: 'a', label: 'A' }]} data={[{ a: 'hello' }]} />)
    expect(screen.getByText('hello')).toBeTruthy()
  })
})


describe('ScanMiniPlayer smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(<ScanMiniPlayer />)
    expect(container).toBeTruthy()
  })

  it('re-shows on show-scan-miniplayer event even when hidden', () => {
    const { rerender } = render(<ScanMiniPlayer />)
    expect(screen.queryByText('Scan idle')).toBeTruthy()
    // Hide it.
    const btn = screen.getByRole('button', { name: /\u00d7$/ })
    fireEvent.click(btn)
    rerender(<ScanMiniPlayer />)
    expect(screen.queryByText('Scan idle')).toBeNull()
    // Dispatch the show event and re-render; the miniplayer should come back.
    window.dispatchEvent(new CustomEvent('show-scan-miniplayer'))
    rerender(<ScanMiniPlayer />)
    expect(screen.queryByText('Scan idle')).toBeTruthy()
  })
})

describe('ReportBuilder smoke', () => {
  it('renders without crashing', () => {
    const { container } = render(<ReportBuilder />)
    expect(container).toBeTruthy()
  })

  it('shows empty state', () => {
    render(<ReportBuilder />)
    expect(screen.getByText('Drag findings here to build a report')).toBeTruthy()
  })
})

describe('BookmarksDialog smoke', () => {
  it('renders nothing when closed', () => {
    const { container } = render(<BookmarksDialog open={false} onClose={() => {}} />)
    expect(container).toBeTruthy()
  })

  it('renders when open', () => {
    render(<BookmarksDialog open={true} onClose={() => {}} />)
    expect(screen.getByText('Bookmarked Views')).toBeTruthy()
  })
})
