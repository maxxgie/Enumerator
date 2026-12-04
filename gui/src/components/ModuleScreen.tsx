import { useState, useEffect } from 'react'
import { getModule } from '../data/navigation'
import { ModuleTabs } from './ModuleTabs'
import { SubTabs } from './SubTabs'
import { Metrics } from './Metrics'
import { DataTable } from './DataTable'
import { Panel } from './Panel'
import { PageHeader } from './PageHeader'
import { useApi } from '../hooks/useApi'

interface ModuleScreenProps {
  moduleId: string
  subtabId?: string
  mainTabId: string
}

export function ModuleScreen({ moduleId, subtabId, mainTabId }: ModuleScreenProps) {
  const module = getModule(moduleId)
  const [activeSubtab, setActiveSubtab] = useState(subtabId || module?.subtabs[0]?.id || '')
  const [data, setData] = useState<Record<string, any[]>>({})
  const [loading, setLoading] = useState(false)
  const { fetchModuleData } = useApi()

  useEffect(() => {
    if (module?.subtabs.length) {
      setActiveSubtab(subtabId || module.subtabs[0].id)
    }
  }, [module, subtabId])

  useEffect(() => {
    if (activeSubtab && module) {
      loadData(activeSubtab)
    }
  }, [activeSubtab, module])

  const loadData = async (subtabId: string) => {
    setLoading(true)
    try {
      const result = await fetchModuleData(moduleId, subtabId)
      setData(prev => ({ ...prev, [subtabId]: result }))
    } catch (error) {
      console.error('Failed to load data:', error)
      setData(prev => ({ ...prev, [subtabId]: [] }))
    } finally {
      setLoading(false)
    }
  }

  if (!module) {
    return <div className="panel-b">Module not found: {moduleId}</div>
  }

  const currentSubtab = module.subtabs.find(s => s.id === activeSubtab)
  const subtabData = data[activeSubtab] || []

  return (
    <div>
      <PageHeader
        title={module.label}
        description={module.description}
        meta={
          <>
            <div>Program: example.com</div>
            <div>Last updated: {new Date().toLocaleString()}</div>
          </>
        }
      />

      <ModuleTabs
        mainTabId={mainTabId}
        activeModule={moduleId}
        onModuleChange={() => {}}
      />

      {module.metrics.length > 0 && <Metrics metrics={module.metrics} />}

      <div className="panel">
        <div className="panel-h">
          <span>Configuration</span>
          {module.primary_action && (
            <button className="primary" onClick={() => console.log('Run:', module.primary_action)}>
              {module.primary_action}
            </button>
          )}
        </div>
        <div className="panel-b">
          <div className="kv">
            <div>Scope</div><div>example.com (3 domains, 8 hosts)</div>
            <div>Auth</div><div>None configured</div>
            <div>Rate Limit</div><div>10 req/s per host</div>
            <div>Workers</div><div>4 active</div>
          </div>
        </div>
      </div>

      {module.subtabs.length > 1 && (
        <SubTabs
          subtabs={module.subtabs}
          activeId={activeSubtab}
          onChange={setActiveSubtab}
        />
      )}

      {currentSubtab && (
        <div className="panel">
          <div className="panel-h">
            <span>{currentSubtab.label}</span>
            <span className="tag">{subtabData.length} rows</span>
          </div>
          <div className="panel-b">
            <DataTable
              columns={currentSubtab.columns}
              data={subtabData}
              loading={loading}
              onRowClick={(row) => console.log('Row clicked:', row)}
            />
            <div className="rowfoot">
              <span>Showing {subtabData.length} rows</span>
              <div className="pager">
                <button className="ghost" disabled>‹</button>
                <span>1</span>
                <button className="ghost" disabled>›</button>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="split2">
        <Panel title="Details" subtitle="Select a row to view details">
          <div className="kv" style={{ fontSize: '11px' }}>
            <div>No row selected</div><div>Click a row in the table above</div>
          </div>
        </Panel>
        <Panel title="Evidence" subtitle="Supporting evidence for selected finding">
          <div className="kv" style={{ fontSize: '11px' }}>
            <div>No evidence</div><div>Select a finding to view evidence</div>
          </div>
        </Panel>
      </div>

      <div className="section-title">History</div>
      <DataTable
        columns={[
          { key: 'timestamp', label: 'Time' },
          { key: 'action', label: 'Action' },
          { key: 'user', label: 'User' },
          { key: 'details', label: 'Details' }
        ]}
        data={[
          { timestamp: '2024-12-04 10:30', action: 'Scan started', user: 'admin', details: 'Full security scan' },
          { timestamp: '2024-12-04 09:15', action: 'Config changed', user: 'admin', details: 'Rate limit updated to 10/s' },
          { timestamp: '2024-12-03 16:45', action: 'Report generated', user: 'analyst', details: 'Executive summary PDF' }
        ]}
        loading={false}
      />
    </div>
  )
}