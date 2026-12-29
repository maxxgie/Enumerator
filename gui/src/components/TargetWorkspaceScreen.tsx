import { useCallback, useEffect, useState } from 'react'
import { useAppStore } from '../store/appStore'
import { ReconTargetsScreen } from './ReconWorkspaceViews'
import { ProgramManager } from './ProgramManager'
import { ScopeRulesManager } from './ScopeRulesManager'

interface TargetRow {
  id: number
  value: string
  type: string
  excluded?: boolean
  in_scope?: boolean
}

const STEPS = [
  { id: 'programs', label: '1. Programs', subtitle: 'Create and select the engagement program.' },
  { id: 'targets', label: '2. Targets', subtitle: 'Capture root/wildcard domains, URLs, IPs, CIDRs, ASNs, orgs and exclusions.' },
  { id: 'scope', label: '3. Scope Rules', subtitle: 'Define allow and deny rules that drive validation.' },
  { id: 'inventory', label: '4. Target Inventory', subtitle: 'Review the initial target inventory and scope status.' },
]

export function TargetWorkspaceScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [step, setStep] = useState('programs')
  const [targets, setTargets] = useState<TargetRow[]>([])
  const [loading, setLoading] = useState(false)
  const [programCount, setProgramCount] = useState(0)
  const [ruleCount, setRuleCount] = useState(0)

  const loadTargets = useCallback(async (pid: number | null) => {
    if (pid == null) { setTargets([]); return }
    setLoading(true)
    try {
      const res = await fetch(`/api/gui/recon/targets?program_id=${pid}`)
      const data = await res.json()
      setTargets(Array.isArray(data.targets) ? data.targets : [])
    } catch {
      setTargets([])
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadTargets(activeProgramId) }, [activeProgramId, loadTargets, refreshKey])

  const totalTargets = targets.length
  const excludedCount = targets.filter(t => t.excluded).length
  const outOfScopeCount = targets.filter(t => t.in_scope === false).length
  const inScopeCount = totalTargets - outOfScopeCount

  const kpis: Array<[string, number | string, boolean]> = [
    ['Programs', programCount, false],
    ['Targets', totalTargets, false],
    ['In scope', inScopeCount, true],
    ['Excluded', excludedCount, false],
    ['Out of scope', outOfScopeCount, false],
    ['Scope rules', ruleCount, false],
  ]

  const stepDef = STEPS.find(s => s.id === step) || STEPS[0]

  return (
    <div className="recon-workspace">
      <div className="recon-sticky">
        <div className="recon-header">
          <div>
            <h3 className="recon-workspace-title-sm">Target</h3>
            <div className="recon-subtitle">{stepDef.subtitle}</div>
          </div>
          <div className="recon-header-actions">
            <button className="recon-btn" onClick={() => loadTargets(activeProgramId)} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</button>
            <button className="recon-btn" onClick={() => { const blob = new Blob([JSON.stringify(targets, null, 2)], { type: 'application/json' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'target-inventory.json'; a.click(); URL.revokeObjectURL(url) }}>Export JSON</button>
          </div>
        </div>
        <div className="tabs recon-tabs recon-main-tabs" role="tablist" aria-label="Target steps">
          {STEPS.map(s => (
            <button key={s.id} role="tab" aria-selected={step === s.id} className={step === s.id ? 'active' : ''} onClick={() => setStep(s.id)}>
              {s.label}
            </button>
          ))}
        </div>
        <div className="recon-kpis">
          {kpis.map(([label, value, live]) => (
            <div key={label} className={`recon-kpi ${live ? 'live' : ''}`}>
              <span className="recon-kpi-label">{label}</span>
              <span className="recon-kpi-value">{value}</span>
            </div>
          ))}
        </div>
      </div>

      {step === 'programs' && <ProgramManager onCount={setProgramCount} />}
      {step === 'targets' && <ReconTargetsScreen />}
      {step === 'scope' && <ScopeRulesManager onCount={setRuleCount} />}
      {step === 'inventory' && (
        <div className="panel">
          <div className="panel-h"><span>Target Inventory</span><span className="tag">{targets.length} targets</span></div>
          <div className="panel-b">
            {targets.length === 0 ? (
              <div style={{ color: '#888', fontSize: 12 }}>No targets yet. Add targets in step 2.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Target</th><th>Type</th><th>Scope</th><th>Excluded</th></tr></thead>
                  <tbody>
                    {targets.map(t => (
                      <tr key={t.id} style={{ opacity: t.excluded ? 0.6 : 1 }}>
                        <td style={{ fontFamily: 'monospace' }}>{t.value}</td>
                        <td>{t.type}</td>
                        <td style={{ color: t.in_scope ? '#6f6' : '#f88' }}>{t.in_scope ? 'In scope' : 'Out of scope'}</td>
                        <td>{t.excluded ? 'Yes' : 'No'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
