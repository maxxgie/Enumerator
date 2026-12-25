import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { WorkspaceTabs } from '../components/WorkspaceTabs'
import { DockLayout } from '../components/DockLayout'
import { CommandPalette } from '../components/CommandPalette'
import { StatusBar } from '../components/StatusBar'
import { DataTable } from '../components/DataTable'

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
    expect(screen.getByText('Tab 1')).toBeInTheDocument()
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
    expect(screen.getByText('No data available')).toBeInTheDocument()
  })

  it('renders rows', () => {
    render(<DataTable columns={[{ key: 'a', label: 'A' }]} data={[{ a: 'hello' }]} />)
    expect(screen.getByText('hello')).toBeInTheDocument()
  })
})
