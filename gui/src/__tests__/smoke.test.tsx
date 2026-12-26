import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { WorkspaceTabs } from '../components/WorkspaceTabs'
import { DockLayout } from '../components/DockLayout'
import { CommandPalette } from '../components/CommandPalette'
import { StatusBar } from '../components/StatusBar'
import { DataTable } from '../components/DataTable'
import { ScanMiniPlayer } from '../components/ScanMiniPlayer'
import { GraphView } from '../components/GraphView'
import { ReportBuilder } from '../components/ReportBuilder'
import { BookmarksDialog } from '../components/BookmarksDialog'

// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const window: any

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
    const { container } = render(<DockLayout panels={{}} centerContent={<div>content</div>} />)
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
    const { container } = render(<StatusBar state="idle" queue={0} workers={0} scopeCount={0} findingsOpen={0} modulePath="test" schemaVersion={1} projectName="proj" enginesRunning={0} />)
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
    const btn = screen.getByRole('button', { name: /×$/ })
    fireEvent.click(btn)
    rerender(<ScanMiniPlayer />)
    expect(screen.queryByText('Scan idle')).toBeNull()
    window.dispatchEvent(new CustomEvent('show-scan-miniplayer'))
    rerender(<ScanMiniPlayer />)
    expect(screen.queryByText('Scan idle')).toBeTruthy()
  })
})

function node(id?: string, node_type?: string, value?: string, label?: string): any {
  return { id, node_type, value, label }
}
function edge(source?: string, target?: string, relation?: string): any {
  return { source, target, relation }
}

describe('GraphView expand/collapse', () => {
  const baseNodes = [
    node('n1', 'domain', 'example.com'),
    node('n2', 'ip_address', '93.184.216.34'),
    node('n3', 'port', '443', 'HTTPS'),
    node('n4', 'technology', 'React'),
    node('n5', 'finding', 'XSS', 'Cross-site scripting'),
    node('n6', 'certificate', 'lets-encrypt', 'TLS cert'),
  ]
  const baseEdges = [
    edge('n1', 'n2'),
    edge('n1', 'n3'),
    edge('n2', 'n3'),
    edge('n1', 'n4'),
    edge('n1', 'n5'),
    edge('n1', 'n6'),
  ]

  function renderGraph() {
    return render(<GraphView nodes={baseNodes} edges={baseEdges} height={300} />)
  }

  it('hides domain nodes and only the edges touching them when domain collapses', () => {
    const { container } = renderGraph()
    expect(screen.getByText('example.com')).toBeTruthy()
    expect(screen.getByText('93.184.216.3')).toBeTruthy()
    expect(screen.getByText('HTTPS')).toBeTruthy()
    expect(screen.getByText('React')).toBeTruthy()
    expect(screen.getByText('Cross-site s')).toBeTruthy()
    expect(screen.getByText('TLS cert')).toBeTruthy()
    const toggle = screen.getByRole('button', { name: /.domain \(1\)/i })
    fireEvent.click(toggle)
    // Contract: collapsing the domain removes the domain node and every
    // non-port node that was bound to it, and only the edges touching the
    // domain are removed (the ip↔port edge is kept).
    // Read DOM state after click rather than asserting a glyph; glyph parsing
    // is not a reliable DOM target in jsdom and the behavioral assertion is the point.
    expect(screen.queryByText('example.com')).toBeNull()
    expect(screen.queryByText('93.184.216.3')).toBeNull()
    expect(screen.queryByText('React')).toBeNull()
    expect(screen.queryByText('Cross-site s')).toBeNull()
    expect(screen.queryByText('TLS cert')).toBeNull()
    expect(screen.getByText('HTTPS')).toBeTruthy()
    // Edge coverage: only the ip↔port edge remains.
    const lines = container.querySelectorAll('svg line')
    expect(lines).toHaveLength(1)
    expect(lines[0]).toHaveAttribute('x1', '140')
    expect(lines[0]).toHaveAttribute('y1', '40')
    expect(lines[0]).toHaveAttribute('x2', '210')
    expect(lines[0]).toHaveAttribute('y2', '40')
  })
})
