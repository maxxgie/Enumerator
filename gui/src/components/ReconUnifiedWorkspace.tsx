import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import { useAppStore } from '../store/appStore'

import { useNavigate } from 'react-router-dom'

import { PassiveSubdomainDiscoveryScreen } from './PassiveSubdomainDiscoveryScreen'
import { ReconVisibilityContext } from './ReconVisibility'

import { ReconCapabilityScreen, type ReconCapability, type ReconFinding } from './ReconCapabilityScreen'

import { ReconFeedResultsScreen, ReconHistoryScreen } from './ReconWorkspaceViews'

import { ReconSection, AssetList } from './ReconUi'

import { ReconAssetDrawer } from './ReconAssetDrawer'

import {

  DistributionBars, DonutChart, GrowthChart, Heatmap, RelationshipGraph, TimelineList, typeColor,

  type ChartDatum,

} from './ReconVisuals'

import {

  EMPTY_FILTERS, FILTER_LABELS, WORKSPACE_SECTIONS, activeFilterCount, buildFilterOptions,

  capabilityLabel, filterReconItems, formatCount, formatTime, itemAlive, itemCloud,

  itemIssuer, itemSeverity, itemStatusCode, itemTechnologies, liveFindingToItem, mergeReconItems,


} from './reconWorkspaceModel'

import type {

  GlobalFilters, ReconGraph, ReconItem, ReconRun, TimelineEvent,

} from './reconWorkspaceModel'
import {
  RECON_TABS, findNavByCapability, leafCapabilityIds, leafItems, navGroup, navLeaf, navTab, resolveNavLocation,
} from './reconNavigation'



const PASSIVE_CAP: ReconCapability = {

  id: 'passive-subdomain-discovery',

  label: 'Passive Subdomain Discovery',

  description: 'Discover subdomains using passive sources (Subfinder, Amass passive and providers).',

  category: 'Recon',

  kind: 'passive',

  settings: [],

  engines: [],

}



const LEGACY_FEED_MAP: Record<string, string> = {

  'active-dns-discovery': 'dns-resolution',

  'dns-validation': 'dns-enumeration',

  'http-discovery': 'service-discovery',

}



import { capForRunKind } from '../utils/reconRunKindMap'

const FEED_PREFIX = 'fedTargets:'

export { RUN_KIND_TO_CAP, _RUN_KIND_TO_CAP, RUN_KIND_TO_CAPABILITY, RUN_KIND_TO_CAPABILITY_MAP, capForRunKind } from '../utils/reconRunKindMap'

const AUTO_INPUT_TYPES: Record<string, string[]> = {
  'active-subdomain-discovery': ['subdomain', 'domain'],
  'dns-resolution': ['subdomain', 'domain'],
  'dns-enumeration': ['subdomain', 'domain', 'ip', 'dns_record'],
  'network-discovery': ['ip', 'subdomain', 'domain', 'service'],
  'service-discovery': ['ip', 'subdomain', 'domain'],
  'technology-detection': ['service', 'url'],
  'content-discovery': ['url', 'service'],
  'application-mapping': ['url', 'service'],
  'api-discovery': ['url', 'endpoint', 'api'],
  'parameter-discovery': ['endpoint', 'url', 'api'],
  'authentication-surface': ['url', 'endpoint'],
  'security-configuration': ['url', 'service'],
  'cloud-infrastructure': ['domain', 'ip'],
  'javascript-discovery': ['url', 'javascript'],
  'screenshot-collection': ['url', 'service'],
  'tls-analysis': ['service', 'url'],
  'email-intelligence': ['domain', 'subdomain'],
  'historical-data': ['domain', 'subdomain', 'url'],
  'domain-intelligence': ['domain', 'subdomain'],
  'certificate-intelligence': ['domain', 'subdomain'],
}

const FIXED_FILTER_OPTIONS: Partial<Record<keyof GlobalFilters, string[]>> = {

  alive: ['alive', 'dead', 'unknown'],

  ipVersion: ['ipv4', 'ipv6'],

  scanTime: ['1h', '24h', '7d', '30d'],

  confidence: ['high', 'medium', 'low'],

}



function FilterSelect({

  label, value, options, onChange,

}: {

  label: string

  value: string

  options: string[]

  onChange: (value: string) => void

}) {

  return (

    <label className="recon-filter">

      <span>{label}</span>

      <select value={value} onChange={e => onChange(e.target.value)}>

        <option value="">All</option>

        {options.map(o => <option key={o} value={o}>{o}</option>)}

      </select>

    </label>

  )

}



function QuickCaps({

  ids, capabilities, onRun, onRerun, scanStates, runTimes,

}: {

  ids: string[]

  capabilities: ReconCapability[]

  onRun: (id: string) => void

  onRerun?: (id: string) => void

  scanStates?: Record<string, string>

  runTimes?: Record<string, string>

}) {

  return (

    <>

      {ids.slice(0, 2).map(id => {
        const scanned = scanStates?.[id] === 'completed'
        const when = runTimes?.[id]
        return (
          <span key={id} className="recon-quick-wrap" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <button

              type="button"

              className="recon-quick-btn"

              title={scanned ? `Already scanned${when ? ` · ${when}` : ''}` : `Run ${capabilityLabel(capabilities, id)}`}

              onClick={() => onRun(id)}

            >▶ {capabilityLabel(capabilities, id)}</button>
            {scanned && (
              <span className="recon-chip ok" title={when || 'completed'}>
                scanned{when ? ` · ${when}` : ''}{(capabilities.find(c => c.id === id) as any)?.last_run?.new_since_previous ? ` · +${(capabilities.find(c => c.id === id) as any).last_run.new_since_previous} new` : ''}
              </span>
            )}
            {scanned && onRerun && (
              <button type="button" className="recon-btn" style={{ fontSize: 10, padding: '1px 6px' }} onClick={() => onRerun(id)} title="Re-run with last targets">↻ Re-run</button>
            )}
          </span>
        )
      })}

    </>

  )

}



function VisualGallery({ items, onSelect }: { items: ReconItem[]; onSelect: (value: string) => void }) {

  const shots = items.filter(i => i.metadata?.screenshot || i.type === 'screenshot').slice(0, 24)

  if (!shots.length) return null

  return (

    <div className="recon-gallery">

      {shots.map((item, i) => {

        const shot = String(item.metadata?.screenshot || '')

        return (

          <button key={`${item.value}-${i}`} type="button" className="recon-gallery-card" onClick={() => onSelect(item.value)}>

            {shot ? (

              <img

                loading="lazy"

                alt={String(item.metadata?.title || item.value)}

                src={`/api/gui/recon/screenshot?path=${encodeURIComponent(shot)}`}

                onError={e => { (e.currentTarget as HTMLImageElement).style.display = 'none' }}

              />

            ) : <div className="recon-gallery-placeholder">No image</div>}

            <div className="recon-gallery-title">{String(item.metadata?.title || item.value)}</div>

            <div className="recon-gallery-meta">{item.value}</div>

          </button>

        )

      })}

    </div>

  )

}



function splitCounts(values: string[]): ChartDatum[] {

  const counts = new Map<string, number>()

  for (const v of values) {

    const key = (v || 'unknown').trim() || 'unknown'

    counts.set(key, (counts.get(key) || 0) + 1)

  }

  return Array.from(counts.entries())

    .map(([label, value]) => ({ label, value, color: typeColor(label) }))

    .sort((a, b) => b.value - a.value)

}



export function ReconUnifiedWorkspace({ focus = 'all', visible = true }: { focus?: string; visible?: boolean }) {

  const navigate = useNavigate()

  const activeProgramId = useAppStore(s => s.activeProgramId)

  const programParam = activeProgramId != null ? { program_id: activeProgramId } : {}



  const [capabilities, setCapabilities] = useState<ReconCapability[]>([])

  const [savedValues, setSavedValues] = useState<Record<string, any>>({})


  const [inventoryRows, setInventoryRows] = useState<any[]>([])

  const [invStats, setInvStats] = useState<any>({ by_type: {}, by_source: {} })

  const [stats, setStats] = useState<Record<string, any>>({})

  const [graph, setGraph] = useState<ReconGraph>({ nodes: [], edges: [] })

  const [runs, setRuns] = useState<ReconRun[]>([])

  const [timeline, setTimeline] = useState<TimelineEvent[]>([])

  const [liveItems, setLiveItems] = useState<ReconItem[]>([])

  const [lastRefresh, setLastRefresh] = useState('')

  const [exportMsg, setExportMsg] = useState('')

  const [scanStates, setScanStates] = useState<Record<string, string>>({})

  const [selectedValue, setSelectedValue] = useState('')

  const [searchInput, setSearchInput] = useState('')

  const search = useDeferredValue(searchInput)

  const [filters, setFilters] = useState<GlobalFilters>({ ...EMPTY_FILTERS })

  const [showMoreFilters, setShowMoreFilters] = useState(false)

  const [fedValues, setFedValues] = useState<Record<string, string[]>>({})

  const [feedNonce, setFeedNonce] = useState(0)

  const [activeCapability, setActiveCapability] = useState(PASSIVE_CAP.id)
  const [runnerOpen, setRunnerOpen] = useState(false)
  const [navSelection, setNavSelection] = useState<{ tabId: string; groupId: string; leafId: string } | null>(null)
  const prevTabRef = useRef<string | null>(null)

  useEffect(() => {

    if (!capabilities.length) return

    if (focus && (capabilities.some(c => c.id === focus) || focus === PASSIVE_CAP.id)) {

      setActiveCapability(LEGACY_FEED_MAP[focus] || focus)

    }

  }, [capabilities, focus])





  useEffect(() => {

    let cancelled = false

    ;(async () => {

      try {

        const res = await fetch(`/api/gui/recon/capabilities${activeProgramId != null ? `?program_id=${activeProgramId}` : ''}`)

        const data = await res.json()

        if (cancelled) return

                const loadedCaps = Array.isArray(data.capabilities) ? data.capabilities : []
        setCapabilities(loadedCaps)
        setSavedValues(data.saved_values || {})
        // Clear stale scan state from the previous program, then seed from the new response.
        setScanStates(() => {
          const next: Record<string, string> = {}
          for (const c of loadedCaps) {
            const lr = (c as any).last_run
            if (lr && (lr.status === 'completed' || lr.status === 'done')) {
              if (!next[c.id] || next[c.id] !== 'running') next[c.id] = 'completed'
            }
          }
          return next
        })


      } catch {

        if (!cancelled) setCapabilities([])

      } finally {


      }

    })()

    try {

      const restored: Record<string, string[]> = {}

      for (let i = 0; i < sessionStorage.length; i++) {

        const key = sessionStorage.key(i)

        if (key && key.startsWith(FEED_PREFIX)) {

          const vals = JSON.parse(sessionStorage.getItem(key) || '[]')

          if (Array.isArray(vals) && vals.length) restored[key.slice(FEED_PREFIX.length)] = vals.map(String)

        }

      }

      if (Object.keys(restored).length) setFedValues(prev => ({ ...prev, ...restored }))

    } catch { /* ignore storage errors */ }

        return () => { cancelled = true }


  }, [activeProgramId])




  const refreshWorkspace = useCallback(async () => {

    const params = new URLSearchParams()

    if (activeProgramId != null) params.set('program_id', String(activeProgramId))

    const invParams = new URLSearchParams(params)

    invParams.set('limit', '5000')

    const relParams = new URLSearchParams(params)

    relParams.set('limit', '2000')

    const timelineParams = new URLSearchParams(params)

    timelineParams.set('limit', '400')

    try {

      const [invRes, statsRes, relRes, histRes, tlRes] = await Promise.all([

        fetch(`/api/gui/recon/inventory?${invParams.toString()}`).then(r => r.json()).catch(() => ({})),

        fetch(`/api/gui/recon/stats?${params.toString()}`).then(r => r.json()).catch(() => ({})),

        fetch(`/api/gui/recon/relationships?${relParams.toString()}`).then(r => r.json()).catch(() => ({})),

        fetch(`/api/gui/recon/history?${params.toString()}`).then(r => r.json()).catch(() => ({})),

        fetch(`/api/gui/recon/timeline?${timelineParams.toString()}`).then(r => r.json()).catch(() => ({})),

      ])

      setInventoryRows(Array.isArray(invRes.items) ? invRes.items : [])

      setInvStats(invRes.stats || { by_type: {}, by_source: {} })

      setStats(statsRes.stats || {})

      setGraph({

        nodes: Array.isArray(relRes.nodes) ? relRes.nodes : [],

        edges: Array.isArray(relRes.edges) ? relRes.edges : [],

      })

      const loadedRuns = Array.isArray(histRes.runs) ? histRes.runs : []
      setRuns(loadedRuns)
      setScanStates(prev => {
        const next = { ...prev }
        for (const r of loadedRuns) {
          if (!r?.kind) continue
          if (r.status === 'completed' || r.status === 'done') {
            const capId = capForRunKind(r.kind)
            if (!next[capId] || next[capId] !== 'running') next[capId] = 'completed'
          }
        }
        return next
      })

      setTimeline(Array.isArray(tlRes.timeline) ? tlRes.timeline : [])

      setLastRefresh(new Date().toLocaleTimeString())

    } catch {

      // A later poll retries; the workspace keeps the last good dataset.

    }

  }, [activeProgramId])



  useEffect(() => {

    if (!visible) return

    refreshWorkspace()

    const timer = window.setInterval(refreshWorkspace, 5000)

    const onRefresh = () => { refreshWorkspace() }

    window.addEventListener('refresh-data', onRefresh)

    return () => {

      window.clearInterval(timer)

      window.removeEventListener('refresh-data', onRefresh)

    }

  }, [refreshWorkspace, visible])



  const unifiedItems = useMemo(() => mergeReconItems(inventoryRows, liveItems), [inventoryRows, liveItems])



  const addLiveFinding = useCallback((finding: ReconFinding) => {

    const item = liveFindingToItem(finding)

    if (!item) return

    setLiveItems(prev => {

      const key = `${item.type}:${item.value.toLowerCase()}`

      const idx = prev.findIndex(x => `${x.type}:${x.value.toLowerCase()}` === key)

      if (idx === -1) return [...prev, item]

      const next = [...prev]

      next[idx] = mergeReconItems([prev[idx]], [item])[0] || prev[idx]

      return next

    })

  }, [])



  const setCapStatus = useCallback((capId: string, status: string) => {

    setScanStates(prev => (prev[capId] === status ? prev : { ...prev, [capId]: status }))

  }, [])



  const filteredItems = useMemo(

    () => filterReconItems(unifiedItems, search, filters, Date.now()),

    [unifiedItems, search, filters, lastRefresh],

  )



  const filterOptions = useMemo(() => buildFilterOptions(unifiedItems), [unifiedItems])

  const activeCount = activeFilterCount(filters)



  const setFilter = useCallback((key: keyof GlobalFilters, value: string) => {

    setFilters(prev => ({ ...prev, [key]: value }))

  }, [])



  const sectionFiltered = useMemo(() => {

    const map: Record<string, ReconItem[]> = {}

    for (const def of WORKSPACE_SECTIONS) map[def.id] = []

    for (const item of filteredItems) {

      for (const def of WORKSPACE_SECTIONS) {

        if (def.match(item)) map[def.id].push(item)

      }

    }

    return map

  }, [filteredItems])



  const sectionHasData = useMemo(() => {

    const map: Record<string, boolean> = {}

    for (const def of WORKSPACE_SECTIONS) map[def.id] = unifiedItems.some(def.match)

    return map

  }, [unifiedItems])



  const derived = useMemo(() => {

    const byType: Record<string, number> = {}

    const techSet = new Set<string>()

    let live = 0

    let waiting = 0

    for (const item of unifiedItems) {

      byType[item.type] = (byType[item.type] || 0) + 1

      if (itemAlive(item) === 'alive') live += 1

      for (const t of itemTechnologies(item)) techSet.add(t.toLowerCase())

      const sev = itemSeverity(item)

      if (item.type === 'tls_finding' || item.type === 'security' || ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev)) waiting += 1

    }

    return { byType, techCount: techSet.size, live, waiting }

  }, [unifiedItems])



  const engineCoverage = useMemo(() => {

    const map = new Map<string, boolean>()

    for (const cap of capabilities) {

      for (const eng of cap.engines || []) {

        if (eng.builtin) continue

        map.set(eng.id, Boolean(eng.installed))

      }

    }

    const total = map.size

    const installed = Array.from(map.values()).filter(Boolean).length

    return { total, installed }

  }, [capabilities])



  const runningCaps = useMemo(

    () => Object.entries(scanStates).filter(([, s]) => s === 'running').map(([id]) => id),

    [scanStates],

  )

  const runTimes = useMemo(() => {
    const map: Record<string, string> = {}
    for (const c of capabilities) {
      const lr = (c as any).last_run
      if (lr && (lr.status === 'completed' || lr.status === 'done')) {
        if (!map[c.id]) map[c.id] = lr.started_at || lr.finished_at || ''
      }
    }
    for (const r of runs) {
      if (!r?.kind) continue
      if (r.status !== 'completed' && r.status !== 'done') continue
      const capId = capForRunKind(r.kind)
      if (!map[capId]) map[capId] = r.started_at || r.finished_at || ''
    }
    return map
  }, [capabilities, runs])

  const activeTasks = Math.max(Number(stats.active_scans || 0), runningCaps.length)

  const latestRunWithDuration = runs.find(r => r.duration_seconds != null)

  const lastUpdate = lastRefresh || formatTime(stats.last_update || invStats.last_update)



  const totalAssets = Math.max(Number(stats.assets || 0), unifiedItems.length)

  const liveAssets = Math.max(Number(stats.live_assets || invStats.live_assets || 0), derived.live)

  const technologies = Math.max(Number(stats.technologies || 0), derived.techCount)

  const dnsRecords = Math.max(Number(stats.dns_records || 0), derived.byType.dns_record || 0)

  const urls = Math.max(Number(stats.urls || 0), derived.byType.url || 0)

  const apis = Math.max(Number(stats.apis || 0), derived.byType.api || 0)

  const endpoints = Math.max(Number(stats.endpoints || 0), derived.byType.endpoint || 0)

  const ips = Math.max(Number(stats.ips || 0), derived.byType.ip || 0)

  const certificates = Math.max(Number(stats.certificates || 0), derived.byType.certificate || 0)

  const emails = Math.max(Number(stats.emails || 0), derived.byType.email || 0)

  const waiting = Math.max(Number(stats.vulnerabilities_waiting || invStats.vulnerabilities_waiting || 0), derived.waiting)



  const kpis: Array<[string, string, boolean?]> = [

    ['Total assets', formatCount(totalAssets)],

    ['Live assets', formatCount(liveAssets)],

    ['Technologies', formatCount(technologies)],

    ['DNS records', formatCount(dnsRecords)],

    ['URLs', formatCount(urls)],

    ['APIs', formatCount(apis)],

    ['Endpoints', formatCount(endpoints)],

    ['IP addresses', formatCount(ips)],

    ['Certificates', formatCount(certificates)],

    ['Emails', formatCount(emails)],

    ['Waiting for validation', formatCount(waiting)],

    ['Engine coverage', engineCoverage.total ? `${engineCoverage.installed}/${engineCoverage.total}` : '—'],

    ['Active tasks', String(activeTasks), activeTasks > 0],

    ['Last update', lastUpdate || '—'],

    ['Last scan duration', latestRunWithDuration?.duration_seconds != null ? `${latestRunWithDuration.duration_seconds}s` : '—'],

  ]



  const typeData = useMemo<ChartDatum[]>(() => splitCounts(filteredItems.map(i => i.type)), [filteredItems])

  const sourceData = useMemo<ChartDatum[]>(() => {

    const counts = new Map<string, number>()

    for (const item of filteredItems) {

      for (const src of item.sources) counts.set(src, (counts.get(src) || 0) + 1)

    }

    return Array.from(counts.entries())

      .map(([label, value]) => ({ label, value, color: typeColor(label) }))

      .sort((a, b) => b.value - a.value)

  }, [filteredItems])

  const techData = useMemo<ChartDatum[]>(() => {

    const values: string[] = []

    for (const item of filteredItems) values.push(...itemTechnologies(item))

    return splitCounts(values)

  }, [filteredItems])

  const cloudData = useMemo<ChartDatum[]>(() => {

    const values = filteredItems.map(i => itemCloud(i)).filter(Boolean)

    return splitCounts(values)

  }, [filteredItems])

  const issuerData = useMemo<ChartDatum[]>(() => {

    const values = filteredItems.map(i => itemIssuer(i)).filter(Boolean)

    return splitCounts(values)

  }, [filteredItems])

  const statusData = useMemo<ChartDatum[]>(() => {

    const values = filteredItems.map(i => itemStatusCode(i)).filter(Boolean)

    return splitCounts(values)

  }, [filteredItems])

  const growthData = useMemo(() => {

    const counts = new Map<string, number>()

    for (const item of filteredItems) {

      const ts = Date.parse(item.first_seen || item.last_seen || '')

      if (!Number.isFinite(ts)) continue

      const d = new Date(ts)

      const key = `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`

      counts.set(key, (counts.get(key) || 0) + 1)

    }

    if (!counts.size) {

      for (const r of runs) {

        const ts = Date.parse(r.started_at)

        if (!Number.isFinite(ts)) continue

        const d = new Date(ts)

        const key = `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`

        counts.set(key, (counts.get(key) || 0) + 1)

      }

    }

    return Array.from(counts.entries())

      .sort((a, b) => a[0].localeCompare(b[0]))

      .slice(-18)

      .map(([label, value]) => ({ label, value }))

  }, [filteredItems, runs])



  const heatData = useMemo(() => {

    const counts: Record<string, number> = {}

    const typeCount: Record<string, number> = {}

    const sourceCount: Record<string, number> = {}

    for (const item of filteredItems) {

      for (const src of item.sources) {

        const key = `${item.type}::${src}`

        counts[key] = (counts[key] || 0) + 1

        typeCount[item.type] = (typeCount[item.type] || 0) + 1

        sourceCount[src] = (sourceCount[src] || 0) + 1

      }

    }

    const rows = Object.entries(typeCount).sort((a, b) => b[1] - a[1]).slice(0, 14).map(x => x[0])

    const cols = Object.entries(sourceCount).sort((a, b) => b[1] - a[1]).slice(0, 10).map(x => x[0])

    return { rows, cols, counts }

  }, [filteredItems])



  const graphFiltered = useMemo(() => {

    const q = search.trim().toLowerCase()

    const filtersActive = activeCount > 0

    const allowed = new Set(filteredItems.map(i => i.value.toLowerCase()))

    let nodes = graph.nodes

    if (q || filtersActive) {

      nodes = nodes.filter(n => {

        const val = n.value.toLowerCase()

        const searchOk = !q || val.includes(q)

        const filterOk = !filtersActive || allowed.has(val)

        return searchOk && filterOk

      })

    }

    const ids = new Set(nodes.map(n => n.id))

    const edges = graph.edges.filter(e => ids.has(e.src_id || '') && ids.has(e.dst_id || ''))

    return { nodes, edges }

  }, [graph, filteredItems, search, activeCount])



  const certGraph = useMemo(() => {

    const certVals = new Set(filteredItems.filter(i => i.type === 'certificate').map(i => i.value.toLowerCase()))

    if (!certVals.size || !graph.nodes.length) return { nodes: [], edges: [] }

    const baseNodes = graph.nodes.filter(n => certVals.has(n.value.toLowerCase()) || n.type === 'certificate')

    const ids = new Set(baseNodes.map(n => n.id))

    let edges = graph.edges.filter(e =>

      (e.src_id && ids.has(e.src_id)) || (e.dst_id && ids.has(e.dst_id)) || /cert/i.test(e.relation),

    )

    const expanded = new Set(ids)

    for (const e of edges) {

      if (e.src_id) expanded.add(e.src_id)

      if (e.dst_id) expanded.add(e.dst_id)

    }

    const nodes = graph.nodes.filter(n => expanded.has(n.id)).slice(0, 28)

    const nodeIds = new Set(nodes.map(n => n.id))

    edges = edges.filter(e => nodeIds.has(e.src_id || '') && nodeIds.has(e.dst_id || '')).slice(0, 40)

    return { nodes, edges }

  }, [graph, filteredItems])



  const timelineEntries = useMemo(() => {

    const entries: Array<{ id: string | number; time: string; title: string; detail?: string; source?: string; kind?: string }> = []

    const q = search.trim().toLowerCase()

    const filterActive = q !== '' || activeCount > 0

    const allowed = new Set(filteredItems.map(i => i.value.toLowerCase()))

    const textOk = (text: string) => !q || text.toLowerCase().includes(q)

    for (const t of timeline) {

      const asset = String(t.asset_value || '')

      const title = `${t.event || 'event'} · ${asset}`

      if (filterActive && !textOk(title) && !(asset && allowed.has(asset.toLowerCase()))) continue

      entries.push({

        id: `tl-${t.id}`, time: String(t.created_at || ''), title,

        detail: [t.old_value, t.new_value, t.source].filter(Boolean).join(' · '),

        source: t.source, kind: 'timeline',

      })

    }

    for (const r of runs) {

      const title = `${capabilityLabel(capabilities, r.kind)} · ${r.status}`

      const detail = `${r.query}${r.duration_seconds != null ? ` · ${r.duration_seconds}s` : ''}`

      if (filterActive) {

        const queryMatch = String(r.query || '').split(',').some(v => allowed.has(v.trim().toLowerCase()))

        if (!textOk(`${title} ${detail}`) && !queryMatch) continue

      }

      entries.push({

        id: `run-${r.id}`, time: r.started_at, title, detail, source: r.kind, kind: 'scan',

      })

    }

    if (!timeline.length) {

      for (const item of filteredItems.slice(0, 100)) {

        if (!item.first_seen) continue

        entries.push({

          id: `first-${item.type}-${item.value}`, time: item.first_seen,

          title: `Discovered ${item.value}`, detail: item.sources.join(', '),

          source: item.sources[0], kind: item.type,

        })

      }

    }

    return entries.sort((a, b) => (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0)).slice(0, 300)

  }, [timeline, runs, filteredItems, search, activeCount, capabilities])



  const selectedItem = useMemo<ReconItem | null>(() => {

    if (!selectedValue) return null

    const low = selectedValue.toLowerCase()

    const found = unifiedItems.find(i => i.value.toLowerCase() === low)

    if (found) return found

    const node = graph.nodes.find(n => n.value.toLowerCase() === low)

    if (node) return { value: node.value, type: node.type, sources: [], first_seen: '', last_seen: '', metadata: {} }

    return null

  }, [selectedValue, unifiedItems, graph])



  const runCaps = useMemo<ReconCapability[]>(

    () => [PASSIVE_CAP, ...capabilities.filter(c => c.kind === 'scan')],

    [capabilities],

  )

  const activeDef = runCaps.find(c => c.id === activeCapability) || PASSIVE_CAP

  // Keep runners for in-flight scans mounted (hidden) so navigating tabs does
  // not abort them; restore the active one when returning to its page.
  const mountedRunnerIds = useMemo(() => {
    const ids = new Set<string>()
    if (activeDef.id === PASSIVE_CAP.id || activeDef.kind === 'scan') ids.add(activeDef.id)
    for (const id of runningCaps) ids.add(id)
    return Array.from(ids)
  }, [activeDef, runningCaps])

  useEffect(() => {
    if (!unifiedItems.length) return
    if (activeDef.id === PASSIVE_CAP.id) return
    const types = AUTO_INPUT_TYPES[activeDef.id]
    if (!types || !types.length) return
    if (fedValues[activeDef.id] && fedValues[activeDef.id].length) return
    const vals = Array.from(new Set(unifiedItems.filter(i => types.includes(i.type)).map(i => i.value)))
    if (!vals.length) return
    setFedValues(prev => ({ ...prev, [activeDef.id]: vals }))
    try { sessionStorage.setItem(FEED_PREFIX + activeDef.id, JSON.stringify(vals)) } catch { /* ignore */ }
    setFeedNonce(n => n + 1)
  }, [activeDef.id, unifiedItems]) // eslint-disable-line react-hooks-exhaustive-deps

  const autoInputTypes = AUTO_INPUT_TYPES[activeDef.id] || []
  const sourceToLabel = useMemo(() => {
    const m = new Map<string, string>()
    for (const c of capabilities || []) {
      m.set(String(c.id), String(c.label))
      m.set(String(c.id).toLowerCase(), String(c.label))
      for (const e of (c.engines || [])) {
        m.set(String(e.id), String(e.name || e.id))
        m.set(String(e.id).toLowerCase(), String(e.name || e.id))
      }
    }
    return m
  }, [capabilities])

  const labelSource = (s: string) => {
    const key = String(s || '').trim().replace(/^intel:/i, '')
    const found = sourceToLabel.get(key) || sourceToLabel.get(key.toLowerCase())
    if (found) return found
    return key.replace(/[-_]/g, ' ').replace(/\bw/g, ch => ch.toUpperCase())
  }

  const autoInputAssets = unifiedItems.filter(i => autoInputTypes.includes(i.type))
  const autoInputCount = autoInputAssets.length
  const autoInputSources = Array.from(new Set(autoInputAssets.flatMap(i => i.sources).map(labelSource)))
  const autoInputTimestamp = autoInputAssets.map(i => i.last_seen || i.first_seen).filter(Boolean).sort().slice(-1)[0] || ''

  const handleReloadAutoInput = useCallback(() => {
    const types = AUTO_INPUT_TYPES[activeDef.id] || []
    const vals = Array.from(new Set(unifiedItems.filter(i => types.includes(i.type)).map(i => i.value)))
    setFedValues(prev => ({ ...prev, [activeDef.id]: vals }))
    try { sessionStorage.setItem(FEED_PREFIX + activeDef.id, JSON.stringify(vals)) } catch { /* ignore */ }
    setFeedNonce(n => n + 1)
  }, [activeDef.id, unifiedItems])

  const scanCaps = useMemo(

    () => capabilities.filter(c => c.kind === 'scan').map(c => ({ id: c.id, label: c.label })),

    [capabilities],

  )

  const openCapability = useCallback((capId: string) => {

    const target = LEGACY_FEED_MAP[capId] || capId

    setActiveCapability(target)

    setRunnerOpen(true)

    window.setTimeout(() => {

      document.getElementById('recon-scan-section')?.scrollIntoView({ behavior: 'smooth', block: 'start' })

    }, 80)

  }, [])



  const handleFeedTo = useCallback((capId: string, findings: any[]) => {

    const target = LEGACY_FEED_MAP[capId] || capId

    const values = Array.from(new Set((findings || [])

      .map((f: any) => String(f?.value ?? f?.subdomain ?? f ?? '').trim())

      .filter(Boolean)))

    if (!values.length) return

    setFedValues(prev => ({ ...prev, [target]: values }))

    try { sessionStorage.setItem(FEED_PREFIX + target, JSON.stringify(values)) } catch { /* ignore */ }

    setFeedNonce(n => n + 1)

    openCapability(target)

  }, [openCapability])



  const handleRerun = useCallback((capId: string, targets: string[]) => {

    if (!targets.length) return

    setFedValues(prev => ({ ...prev, [capId]: targets }))

    try { sessionStorage.setItem(FEED_PREFIX + capId, JSON.stringify(targets)) } catch { /* ignore */ }

    setFeedNonce(n => n + 1)

    openCapability(capId)

  }, [openCapability])

  const handleClearHistoryBadge = useCallback(async (capId: string) => {
    try {
      const res = await fetch(`/api/gui/recon/capabilities/${capId}/history${activeProgramId != null ? `?program_id=${activeProgramId}` : ''}`)
      const data = await res.json()
      const runs = Array.isArray(data.runs) ? data.runs : []
      await Promise.all(runs.map((r: any) => fetch(`/api/gui/recon/history/${r.id}`, { method: 'DELETE' })))
      setScanStates(prev => { const next = { ...prev }; delete next[capId]; return next })
      refreshWorkspace()
    } catch { /* ignore */ }
  }, [activeProgramId, refreshWorkspace])

  const handleRerunBadge = useCallback((capId: string) => {
    const cap = capabilities.find(c => c.id === capId) as any
    const lr = cap?.last_run
    let query = lr?.query
    if (!query) {
      const r = runs.filter(x => x.kind === capId && (x.status === 'completed' || x.status === 'done')).sort((a, b) => Number(b.id) - Number(a.id))[0]
      query = r?.query
    }
    const targets = String(query || '').split(/[,\n]/).map(s => s.trim()).filter(Boolean)
    if (targets.length) handleRerun(capId, targets)
  }, [capabilities, runs, handleRerun])



  const clearFed = useCallback((capId: string) => {

    setFedValues(prev => {

      const next = { ...prev }

      delete next[capId]

      return next

    })

    try { sessionStorage.removeItem(FEED_PREFIX + capId) } catch { /* ignore */ }

  }, [])



  const handleSettingsSaved = useCallback((capId: string, values: Record<string, any>) => {

    setSavedValues(prev => ({ ...prev, [capId]: values }))

  }, [])



  const exportWorkspace = async (format: 'json' | 'csv' | 'txt') => {

    const rows = filteredItems.map(it => ({

      value: it.value, type: it.type, sources: it.sources.join('; '),

      confidence: it.metadata?.confidence, first_seen: it.first_seen, last_seen: it.last_seen,

      metadata: it.metadata,

    }))

    try {

      const res = await fetch('/api/gui/recon/export', {

        method: 'POST', headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ capability: 'recon-workspace', findings: rows, format, ...programParam }),

      })

      const data = await res.json()

      setExportMsg(data.path ? `Exported ${data.count ?? rows.length} item(s) to ${data.path}` : (data.error || 'Export failed'))

    } catch (e: any) {

      setExportMsg(e?.message || 'Export failed')

    }

  }





  const moreFilterFields: Array<keyof GlobalFilters> = [

    'engine', 'technology', 'framework', 'server', 'cloud', 'asn',

    'ipVersion', 'issuer', 'dnsRecord', 'severity', 'tag', 'scanTime', 'confidence',

  ]

  const optionFor = (key: keyof GlobalFilters): string[] => FIXED_FILTER_OPTIONS[key] || (filterOptions as any)[key] || []




  const sectionExtra = (id: string, items: ReconItem[]): ReactNode => {

    if (id === 'certificate-intelligence' && certGraph.nodes.length > 0) {

      return (

        <div className="recon-chart-card" style={{ marginBottom: 10 }}>

          <div className="recon-chart-title">Certificate relationships</div>

          <RelationshipGraph nodes={certGraph.nodes} edges={certGraph.edges} selected={selectedValue} onSelect={setSelectedValue} compact height={220} />

        </div>

      )

    }

    if (id === 'visual-recon') return <VisualGallery items={items} onSelect={setSelectedValue} />

    return null

  }



  const isCapabilityFocus = Boolean(focus) && (capabilities.some(c => c.id === focus || LEGACY_FEED_MAP[c.id] === focus) || focus === PASSIVE_CAP.id || LEGACY_FEED_MAP[focus || ''] !== undefined)

  const isCapabilityPage = isCapabilityFocus && focus !== 'all' && focus !== 'overview'

  const focusCapId = LEGACY_FEED_MAP[focus || ''] || focus || ''

  const resolvedNav = useMemo(() => {
    if (isCapabilityPage) return findNavByCapability(focusCapId) || resolveNavLocation(focus)
    return resolveNavLocation(focus)
  }, [isCapabilityPage, focusCapId, focus])

  const activeNavLoc = navSelection && navSelection.tabId === resolvedNav.tabId ? navSelection : resolvedNav

  const activeTab = navTab(activeNavLoc.tabId) || RECON_TABS[0]

  useEffect(() => {
    if (prevTabRef.current !== null && prevTabRef.current !== activeTab.id) {
      setFilters({ ...EMPTY_FILTERS })
      setSearchInput('')
    }
    prevTabRef.current = activeTab.id
  }, [activeTab.id])
  const activeGroup = navGroup(activeTab, activeNavLoc.groupId) || activeTab.groups[0]
  const activeLeaf = navLeaf(activeGroup, activeNavLoc.leafId) || activeGroup.leaves[0]

  useEffect(() => {
    if (navSelection && navSelection.tabId !== resolvedNav.tabId) setNavSelection(null)
  }, [resolvedNav.tabId, navSelection])

  const selectGroup = useCallback((groupId: string) => {
    const g = activeTab.groups.find(x => x.id === groupId) || activeTab.groups[0]
    setNavSelection({ tabId: activeTab.id, groupId: g.id, leafId: g.leaves[0].id })
  }, [activeTab])

  const selectLeaf = useCallback((leafId: string) => {
    setNavSelection({ tabId: activeTab.id, groupId: activeGroup.id, leafId })
  }, [activeTab, activeGroup])

  const activeLeafItems = useMemo(
    () => leafItems(activeLeaf, filteredItems, sectionFiltered),
    [activeLeaf, filteredItems, sectionFiltered],
  )

  const activeLeafCaps = useMemo(() => leafCapabilityIds(activeLeaf), [activeLeaf])

  const activeLeafHasData = useMemo(
    () => (activeLeaf.sectionIds ? activeLeaf.sectionIds.some(id => sectionHasData[id]) : unifiedItems.length > 0),
    [activeLeaf, sectionHasData, unifiedItems.length],
  )

  const focusTitle = (runnerOpen || isCapabilityPage)
    ? (capabilities.find(c => c.id === activeCapability)?.label || capabilityLabel(capabilities, activeCapability) || 'Reconnaissance')
    : (activeLeaf.title || activeTab.title)

  const isOverviewTab = activeTab.id === 'overview'

  const navigateToTab = useCallback((tabId: string) => {
    setNavSelection(null)
    navigate(`/recon/${tabId}`)
  }, [navigate])



  return (

    <ReconVisibilityContext.Provider value={visible}>

    <div className="recon-workspace">

      <div className="recon-sticky">

        <div className="recon-header">

          <h3 className="recon-workspace-title-sm">{focusTitle}</h3>

          <div className="recon-header-actions">

            {(runnerOpen || isCapabilityPage) && (
              <button className="recon-btn" onClick={() => setRunnerOpen(false)}>← {activeTab.title}</button>
            )}

            <button className="recon-btn" onClick={() => refreshWorkspace()}>Refresh</button>

            <button className="recon-btn" onClick={() => exportWorkspace('json')}>Export JSON</button>

            <button className="recon-btn" onClick={() => exportWorkspace('csv')}>Export CSV</button>

            <button className="recon-btn" onClick={() => exportWorkspace('txt')}>Export TXT</button>

            

            <button className="recon-btn primary" onClick={() => openCapability(activeCapability)}>▶ Run Recon</button>
            {scanStates[activeCapability] === 'completed' && (
              <>
                <span className="recon-chip ok" title={runTimes[activeCapability] || 'completed'}>already scanned{runTimes[activeCapability] ? ` · ${runTimes[activeCapability]}` : ''}{(capabilities.find(c => c.id === activeCapability) as any)?.last_run?.new_since_previous ? ` · +${(capabilities.find(c => c.id === activeCapability) as any).last_run.new_since_previous} new` : ''}</span>
                <button className="recon-btn" style={{ fontSize: 11 }} onClick={() => handleRerunBadge(activeCapability)} title="Re-run with last targets">↻ Re-run</button>
                <button className="recon-btn" style={{ fontSize: 11 }} onClick={() => handleClearHistoryBadge(activeCapability)} title="Clear scan history">Clear</button>
              </>
            )}

          </div>
        </div>

        <div className="tabs recon-tabs recon-main-tabs" role="tablist" aria-label="Recon categories">
          {RECON_TABS.map(tab => {
            const active = activeTab.id === tab.id
            const tabScanned = (tab.groups || []).some(g => (g.leaves || []).some(l => (l.capabilityIds || []).some(id => scanStates[id] === 'completed')))
            return (
              <button
                key={tab.id}
                role="tab"
                aria-selected={active}
                className={active ? 'active' : ''}
                onClick={() => navigateToTab(tab.id)}
              >
                {tab.title}{tabScanned ? ' ✓' : ''}
              </button>
            )
          })}
        </div>

        {!isCapabilityPage && (
          <div className="recon-subnav">
            <div className="recon-subtabs" role="tablist" aria-label={`${activeTab.title} subtabs`}>
              {activeTab.groups.map(group => {
                const active = activeGroup.id === group.id
                return (
                  <button
                    key={group.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={`recon-subtab-btn ${active ? 'active' : ''}`}
                    onClick={() => selectGroup(group.id)}
                  >
                    {group.title}
                  </button>
                )
              })}
            </div>
            <div className="recon-leaf-tabs" role="tablist" aria-label={`${activeGroup.title} views`}>
              {activeGroup.leaves.map(l => {
                const active = activeLeaf.id === l.id
                const caps = l.capabilityIds || []
                const scanned = caps.some(id => scanStates[id] === 'completed')
                const when = caps.map(id => runTimes[id]).filter(Boolean).sort().slice(-1)[0]
                return (
                  <button
                    key={l.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={`recon-leaf-btn ${active ? 'active' : ''}`}
                    onClick={() => selectLeaf(l.id)}
                    title={scanned ? `Already scanned${when ? ` · ${when}` : ''}` : undefined}
                  >
                    {l.title}{scanned ? ' ✓' : ''}
                  </button>
                )
              })}
            </div>
          </div>
        )}

        {isOverviewTab && !isCapabilityPage && (
        <div className="recon-kpis">

          {kpis.map(([label, value, live]) => (

            <div key={label} className={`recon-kpi ${live ? 'live' : ''}`}>

              <span className="recon-kpi-label">{label}</span>

              <span className="recon-kpi-value">{value}{live ? <span className="recon-live-dot" /> : null}</span>

            </div>

          ))}

        </div>

        )}



        {!isCapabilityPage && (
        <div className="recon-filterbar">

          <input

            className="recon-search"

            value={searchInput}

            onChange={e => setSearchInput(e.target.value)}

            placeholder="Search all recon: domains, URLs, IPs, technologies, DNS, emails, certificates, headers, ASN, services, history…"

            aria-label="Global reconnaissance search"

          />

          <FilterSelect label="Type" value={filters.type} options={filterOptions.type} onChange={v => setFilter('type', v)} />

          <FilterSelect label="Alive" value={filters.alive} options={optionFor('alive')} onChange={v => setFilter('alive', v)} />

          <FilterSelect label="Source" value={filters.source} options={filterOptions.source} onChange={v => setFilter('source', v)} />

          <FilterSelect label="HTTP" value={filters.statusCode} options={filterOptions.statusCode} onChange={v => setFilter('statusCode', v)} />

          <button className={`recon-btn ${showMoreFilters ? 'active' : ''}`} onClick={() => setShowMoreFilters(v => !v)}>

            More filters{activeCount ? ` (${activeCount})` : ''} {showMoreFilters ? '▴' : '▾'}

          </button>

          <button className="recon-btn" disabled={!activeCount && !searchInput} onClick={() => { setFilters({ ...EMPTY_FILTERS }); setSearchInput('') }}>Clear</button>

          <span className="recon-filter-note">{formatCount(filteredItems.length)} / {formatCount(unifiedItems.length)} shown</span>

        </div>
        )}



        {!isCapabilityPage && showMoreFilters && (

          <div className="recon-filter-more">

            {moreFilterFields.map(key => (

              <FilterSelect key={key} label={FILTER_LABELS[key]} value={filters[key]} options={optionFor(key)} onChange={v => setFilter(key, v)} />

            ))}

          </div>

        )}

      </div>



      {exportMsg && <div className="recon-export-note">{exportMsg}</div>}









      {isCapabilityPage && (
        <div className="panel" style={{ marginBottom: 8 }}>
          <div className="panel-h">Automatic Input</div>
          <div className="panel-b recon-auto-input">
            {autoInputCount > 0 ? (
              <>
                <div className="recon-auto-section">
                  <div>Data source: project reconnaissance inventory</div>
                  <div>Loaded assets: {autoInputCount}</div>
                </div>
                <div className="recon-auto-meta">
                  <div className="recon-auto-item">Source capabilities: {autoInputSources.length ? autoInputSources.join(', ') : '—'}</div>
                  <div className="recon-auto-item">Latest discovery: {autoInputTimestamp || '—'}</div>
                  <div className="recon-auto-item">Project: {activeProgramId ?? '—'}</div>
                </div>
                <div className="recon-auto-actions">
                  <button className="recon-btn" onClick={handleReloadAutoInput}>Reload auto selection</button>
                  <span className="recon-auto-hint">Targets are pre-filled below; review or edit before running.</span>
                </div>
              </>
            ) : (
              <div>No suitable previous reconnaissance data found. Enter targets manually below.</div>
            )}
          </div>
        </div>
      )}
      {(runnerOpen || isCapabilityPage || runningCaps.length > 0) && (

        <div className="recon-runner-wrap" style={(runnerOpen || isCapabilityPage) ? undefined : { display: 'none' }}>

          {mountedRunnerIds.map(id => {
            const cap = id === PASSIVE_CAP.id ? PASSIVE_CAP : (capabilities.find(c => c.id === id) || activeDef)
            const show = (runnerOpen || isCapabilityPage) && activeDef.id === id
            return (
              <div key={id} style={show ? undefined : { display: 'none' }}>
                {id === PASSIVE_CAP.id ? (
                  <PassiveSubdomainDiscoveryScreen
                    embedded
                    onFeedTo={handleFeedTo}
                    onFinding={addLiveFinding}
                    onStatusChange={status => setCapStatus(PASSIVE_CAP.id, status)}
                    onRefresh={refreshWorkspace}
                  />
                ) : (
                  <ReconCapabilityScreen
                    key={id}
                    embedded
                    capability={cap}
                    savedValues={savedValues[id] || {}}
                    fedTargets={fedValues[id] || []}
                    feedNonce={feedNonce}
                    capabilities={capabilities}
                    onFeedTo={handleFeedTo}
                    onSettingsSaved={handleSettingsSaved}
                    onFinding={addLiveFinding}
                    onStatusChange={status => setCapStatus(id, status)}
                    onRefresh={refreshWorkspace}
                  />
                )}
              </div>
            )
          })}

        </div>

      )}



      {!isCapabilityPage && activeLeaf.special === 'overview' && (

      <ReconSection

        id="recon-section-overview"

        title="Overview & Visual Analytics"

        subtitle="Attack surface overview, engine contribution, discovery growth and live distribution."

        count={filteredItems.length}



        actions={<QuickCaps ids={['service-discovery', 'technology-detection', 'certificate-intelligence']} capabilities={capabilities} onRun={openCapability} scanStates={scanStates} runTimes={runTimes} onRerun={handleRerunBadge} />}

      >

        <div className="recon-chart-grid">

          <div className="recon-chart-card">

            <div className="recon-chart-title">Attack surface overview</div>

            <DonutChart

              data={typeData}

              centerValue={formatCount(filteredItems.length)}

              centerLabel="visible assets"

              onSelect={label => setFilter('type', filters.type === label ? '' : label)}

            />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Engine and source contribution</div>

            <DistributionBars

              data={sourceData}

              empty="No engine contribution yet."

              onSelect={label => setFilter('source', filters.source === label ? '' : label)}

            />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Asset growth and discoveries</div>

            <GrowthChart points={growthData} />

          </div>

        </div>

        <div className="recon-overview-strip">

          <span className="recon-chip">Assets {formatCount(totalAssets)}</span>

          <span className="recon-chip">Live {formatCount(liveAssets)}</span>

          <span className="recon-chip">Technologies {formatCount(technologies)}</span>

          <span className="recon-chip">Relationships {formatCount(graph.edges.length)}</span>

          <span className="recon-chip">Active tasks {activeTasks}</span>

          <span className="recon-chip">Engine coverage {engineCoverage.total ? `${engineCoverage.installed}/${engineCoverage.total}` : '—'}</span>

        </div>

      </ReconSection>

      )}



      {!isCapabilityPage && !activeLeaf.special && (
        <ReconSection
          id={`recon-section-${activeLeaf.id}`}
          title={activeLeaf.title}
          subtitle={activeLeaf.subtitle || `${activeGroup.title} · ${activeTab.title}`}
          count={activeLeafItems.length}
          actions={<QuickCaps ids={activeLeafCaps} capabilities={capabilities} onRun={openCapability} scanStates={scanStates} runTimes={runTimes} onRerun={handleRerunBadge} />}
        >
          {(activeLeaf.sectionIds || []).map(sid => <div key={sid}>{sectionExtra(sid, activeLeafItems)}</div>)}
          <AssetList
            items={activeLeafItems}
            selected={selectedValue}
            onSelect={item => setSelectedValue(item.value)}
            onRunCapability={openCapability}
            actions={activeLeafCaps.map(id => ({ id, label: capabilityLabel(capabilities, id) }))}
            emptyText={activeLeafHasData
              ? 'No assets in this view match the current search and filters.'
              : 'No assets in this view yet. Run one of the related capabilities to collect data.'}
          />
        </ReconSection>
      )}

      {!isCapabilityPage && activeLeaf.special === 'all' && (
        <ReconSection
          id="recon-section-all-assets"
          title="All Recon Assets"
          subtitle="Every asset in the unified inventory that matches the current search and filters."
          count={filteredItems.length}
          actions={<QuickCaps ids={['service-discovery', 'technology-detection', 'certificate-intelligence']} capabilities={capabilities} onRun={openCapability} scanStates={scanStates} runTimes={runTimes} onRerun={handleRerunBadge} />}
        >
          <AssetList
            items={filteredItems}
            selected={selectedValue}
            onSelect={item => setSelectedValue(item.value)}
            onRunCapability={openCapability}
            emptyText={unifiedItems.length
              ? 'No assets match the current search and filters.'
              : 'No assets discovered yet. Run a Recon capability to start.'}
          />
        </ReconSection>
      )}



      {!isCapabilityPage && activeLeaf.special === 'correlation' && (

      <ReconSection

        id="recon-section-correlation"

        title="Recon Correlation & Relationships"

        subtitle="Interactive graph linking domains, IPs, certificates, technologies, organizations, cloud assets, emails and repositories."

        count={graphFiltered.nodes.length}



        actions={<span className="recon-filter-note">{graphFiltered.nodes.length} nodes · {graphFiltered.edges.length} links</span>}

      >

        {graphFiltered.nodes.length > 0 ? (

          <RelationshipGraph

            nodes={graphFiltered.nodes}

            edges={graphFiltered.edges}

            selected={selectedValue}

            onSelect={setSelectedValue}

            height={420}

          />

        ) : (

          <div className="recon-empty">

            {graph.nodes.length

              ? 'No relationships match the current search and filters.'

              : 'No relationships yet. Run reconnaissance capabilities to build the graph.'}

          </div>

        )}

        {graphFiltered.edges.length > 0 && (

          <div className="recon-edge-list">

            {graphFiltered.edges.slice(0, 60).map((e, i) => (

              <div key={e.id ?? i} className="recon-edge-row">

                <button className="recon-asset-link" onClick={() => setSelectedValue(e.source)}>{e.source}</button>

                <span className="recon-chip">{e.relation}</span>

                <button className="recon-asset-link" onClick={() => setSelectedValue(e.target)}>{e.target}</button>

                <span className="recon-muted">{e.src_type || ''} → {e.dst_type || ''}</span>

              </div>

            ))}

          </div>

        )}

      </ReconSection>

      )}



      {!isCapabilityPage && activeLeaf.special === 'timeline' && (

      <ReconSection

        id="recon-section-timeline"

        title="Recon Timeline"

        subtitle="When assets were first and last seen, changes, scan history and engine execution history."

        count={timelineEntries.length}



        actions={<QuickCaps ids={['historical-data', 'domain-intelligence']} capabilities={capabilities} onRun={openCapability} scanStates={scanStates} runTimes={runTimes} onRerun={handleRerunBadge} />}

      >

        <TimelineList entries={timelineEntries} />

      </ReconSection>

      )}



      {!isCapabilityPage && activeLeaf.special === 'analytics' && (

      <ReconSection

        id="recon-section-analytics"

        title="Recon Analytics"

        subtitle="Asset growth, technology and cloud distribution, response codes, issuer spread, engine contribution, scan coverage and discovery heatmap."

        count={filteredItems.length}



      >

        <div className="recon-chart-grid">

          <div className="recon-chart-card">

            <div className="recon-chart-title">Asset type distribution</div>

            <DistributionBars data={typeData} onSelect={label => setFilter('type', filters.type === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Technology distribution</div>

            <DistributionBars data={techData} empty="No technologies detected yet." onSelect={label => setFilter('technology', filters.technology === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Hosting and cloud distribution</div>

            <DistributionBars data={cloudData} empty="No cloud or hosting data yet." onSelect={label => setFilter('cloud', filters.cloud === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Response code distribution</div>

            <DistributionBars data={statusData} empty="No HTTP response codes yet." onSelect={label => setFilter('statusCode', filters.statusCode === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Certificate issuer distribution</div>

            <DistributionBars data={issuerData} empty="No certificate issuers yet." onSelect={label => setFilter('issuer', filters.issuer === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Engine contribution</div>

            <DistributionBars data={sourceData} onSelect={label => setFilter('source', filters.source === label ? '' : label)} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Discovery growth</div>

            <GrowthChart points={growthData} />

          </div>

          <div className="recon-chart-card">

            <div className="recon-chart-title">Scan coverage</div>

            <DistributionBars

              data={splitCounts(runs.map(r => r.kind))}

              empty="No scan runs yet."

            />

          </div>

        </div>

        <div className="recon-chart-card">

          <div className="recon-chart-title">Discovery heatmap: asset type × source</div>

          <Heatmap

            rows={heatData.rows}

            cols={heatData.cols}

            counts={heatData.counts}

            onSelect={(row, col) => setFilters(prev => ({ ...prev, type: row, source: col }))}

          />

        </div>

      </ReconSection>

      )}



      {!isCapabilityPage && activeLeaf.special === 'history' && (

      <ReconSection

        id="recon-section-history"

        title="Execution History"

        subtitle="Stored execution history with result logs, re-run, compare, export and delete."

        count={runs.length}



      >

        <ReconHistoryScreen capabilities={scanCaps} onRerun={handleRerun} />

      </ReconSection>

      )}



      {!isCapabilityPage && activeLeaf.special === 'feed' && (

      <ReconSection

        id="recon-section-feed"

        title="Feed Results"

        subtitle="Prepared input handoff queues between capabilities. Feeding only prepares inputs and never executes the next capability."

        count={Object.values(fedValues).filter(v => v.length > 0).length}



      >

        <ReconFeedResultsScreen capabilities={runCaps} fedValues={fedValues} onOpen={openCapability} onClear={clearFed} />

      </ReconSection>

      )}



      {selectedItem && (

        <ReconAssetDrawer

          item={selectedItem}

          allItems={unifiedItems}

          onClose={() => setSelectedValue('')}

          onSelectAsset={setSelectedValue}

          onRunCapability={openCapability}

        />

      )}

    </div>

    </ReconVisibilityContext.Provider>

  )

}

