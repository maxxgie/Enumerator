import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { navigation, modules, getModule } from './data/navigation'
import { TitleBar } from './components/TitleBar'
import { MenuBar } from './components/MenuBar'
import { Toolbar } from './components/Toolbar'
import { Rail } from './components/Rail'
import { LogDock } from './components/LogDock'
import { ReconProgress } from './components/ReconProgress'
import { StatusBar } from './components/StatusBar'
import { ModuleScreen } from './components/ModuleScreen'
import { ErrorBoundary } from './components/ErrorBoundary'
import { ModuleTabs } from './components/ModuleTabs'
import { SubTabs } from './components/SubTabs'
import SettingsScreen from './components/SettingsScreen'
import { ReportsScreen } from './components/ReportsScreen'
import { TasksScreen } from './components/TasksScreen'
import { ExecutionDashboardScreen } from './components/ExecutionDashboardScreen'
import { PassiveSubdomainDiscoveryScreen } from './components/PassiveSubdomainDiscoveryScreen'
import { ReconnaissanceWorkspaceScreen } from './components/ReconnaissanceWorkspaceScreen'
import { ScheduleScreen } from './components/ScheduleScreen'
import { IntegrationsScreen } from './components/IntegrationsScreen'
import { ApiKeysScreen } from './components/ApiKeysScreen'
import { AnalyticsScreen } from './components/AnalyticsScreen'
import { FingerprintsScreen } from './components/FingerprintsScreen'
import { ValidateScreen } from './components/ValidateScreen'
import { QualityScreen } from './components/QualityScreen'
import { ClaimsScreen } from './components/ClaimsScreen'
import { KbScreen } from './components/KbScreen'
import { DetectionScreen } from './components/DetectionScreen'
import { WorkersScreen } from './components/WorkersScreen'
import { AttackPathScreen } from './components/AttackPathScreen'
import { EvidenceScreen } from './components/EvidenceScreen'
import { LoginDialog } from './components/LoginDialog'
import { AccessDenied } from './components/AccessDenied'
import { canAccess, requiredPermission } from './auth/permissions'
import { PipelineScreen } from './components/PipelineScreen'
import { UpdaterScreen, BackupScreen, ScreenshotsScreen } from './components/SystemOps'
import { EnginesScreen } from './components/EnginesScreen'
import { FindingsScreen } from './components/FindingsScreen'
import { WorkflowsScreen } from './components/WorkflowsScreen'
import { WorkflowBuilderScreen } from './components/WorkflowBuilderScreen'
import { CatalogScreen, ReferenceScreen, ConsoleScreen, RunStoreScreen } from './components/CatalogScreens'
import { AccountScreen } from './components/AccountScreen'
import { ToolsScreen, ScopeTesterScreen } from './components/ToolsScreens'
import { ApiExplorerScreen, JobInspectorScreen, DedupeScreen } from './components/ExploreScreens'
import { IntelligenceScreen, AuditScreen, HealthScreen, ProvidersScreen, BrowserRunsScreen, HttpObsScreen, AuthDeepScreen } from './components/TierAScreens'
import { ProjectSelect } from './components/ProjectSelect'
import { GlobalSearch } from './components/GlobalSearch'
import { CommandPalette } from './components/CommandPalette'
import { ScanMiniPlayer } from './components/ScanMiniPlayer'
import { ReportBuilder } from './components/ReportBuilder'
import { ComparisonView } from './components/ComparisonView'
import { BookmarksDialog } from './components/BookmarksDialog'
import { WorkspacePresetsDialog } from './components/WorkspacePresetsDialog'
import { KeyboardShortcuts } from './components/KeyboardShortcuts'
import { LiveTaskStrip } from './components/LiveTaskStrip'
import { DockLayout } from './components/DockLayout'
import { Notifications, Toasts } from './components/Notifications'
import { HistoryDialog } from './components/HistoryDialog'
import { useAppStore } from './store/appStore'
import { useNotifyStore } from './store/notifyStore'
import { useApi } from './hooks/useApi'
import { useWorkspaceTabs } from './hooks/useWorkspaceTabs'
import { useScrollRestore } from './hooks/useScrollRestore'
import { useWebSocket } from './hooks/useWebSocket'
import { WorkspaceTabs } from './components/WorkspaceTabs'

const moduleMap = new Map(modules.map(m => [m.id, m]))
const TERMINAL_JOB_STATUSES = new Set(['done', 'completed', 'failed', 'cancelled', 'dead'])

interface ProgramRow {
  id: number
  name: string
  platform?: string
  url?: string
  [k: string]: unknown
}

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback
}

function App() {
  const { user, theme, setUser, activeProgramId, activeProgramName, setActiveProgram, navMemory, rememberNav } = useAppStore()
  const { listPrograms, runModuleAction, queueControl, exportProgram, fetchModuleMeta, fetchHealth, getJob, me, logout, guiGet } = useApi()
  const { notify } = useNotifyStore()
  const { tabs: workspaceTabs, openTab: openWorkspaceTab, closeTab: closeWorkspaceTab, closeOthers: closeOtherWorkspaceTabs, closeAll: closeAllWorkspaceTabs, reorderTabs: reorderWorkspaceTabs, applyTabs: applyWorkspaceTabs } = useWorkspaceTabs()
  const location = useLocation()
  const navigate = useNavigate()
  const [programs, setPrograms] = useState<ProgramRow[]>([])
  const [showProjectSelect, setShowProjectSelect] = useState(false)
  const [showPresets, setShowPresets] = useState(false)
  const [showBookmarks, setShowBookmarks] = useState(false)
  const [showComparison, setShowComparison] = useState(false)
  const [showHistory, setShowHistory] = useState(false)
  const [scopeCount, setScopeCount] = useState(0)
  const [refreshKey, setRefreshKey] = useState(0)
  const navProgramRef = useRef<number | null>(null)
  const coldRestoreDoneRef = useRef(false)
  const contentRef = useRef<HTMLElement>(null)
  useScrollRestore(contentRef)

  useEffect(() => {
    const handler = () => setShowPresets(true)
    window.addEventListener('open-presets', handler)
    return () => window.removeEventListener('open-presets', handler)
  }, [])

  useEffect(() => {
    const handler = () => setShowBookmarks(true)
    window.addEventListener('open-bookmarks', handler)
    return () => window.removeEventListener('open-bookmarks', handler)
  }, [])

  // Handle command palette 'close all workspace tabs' event.
  useEffect(() => {
    const handler = () => { closeAllWorkspaceTabs(); navigate('/overview/dashboard') }
    window.addEventListener('close-all-workspace-tabs', handler)
    return () => window.removeEventListener('close-all-workspace-tabs', handler)
  }, [closeAllWorkspaceTabs, navigate])

  useEffect(() => {
    const handler = (e: Event) => {
      const detail = (e as CustomEvent).detail
      if (Array.isArray(detail)) applyWorkspaceTabs(detail)
    }
    window.addEventListener('apply-workspace-tabs', handler)
    return () => window.removeEventListener('apply-workspace-tabs', handler)
  }, [applyWorkspaceTabs])
  const [status, setStatus] = useState({ state: 'idle', queue: 0, workers: 0, findingsOpen: 0, findingsBySeverity: {} as Record<string, number> })
  const [enginesRunning, setEnginesRunning] = useState(0)
  const [schemaVersion, setSchemaVersion] = useState(0)
  const [version, setVersion] = useState('')
  const [dbName, setDbName] = useState('')
  const [rateLimit, setRateLimit] = useState<number | null>(null)

  // Keyboard shortcuts: Ctrl/Cmd+R triggers a data refresh.
  useEffect(() => {
    const handler = () => setRefreshKey((k) => k + 1)
    window.addEventListener('refresh-data', handler)
    return () => window.removeEventListener('refresh-data', handler)
  }, [])

  // Live scan output: refresh module data when a task or job completes via WebSocket.
  const wsProto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws'
  const wsUrl = typeof window !== 'undefined'
    ? `${wsProto}://${window.location.host}/ws`
    : 'ws://127.0.0.1:8090/ws'
  const lastRefreshRef = useRef<number>(0)
  const debounceMs = 3000
  useWebSocket(wsUrl, {
    onMessage: (msg) => {
      const data = (msg?.data ?? {}) as { status?: string }
      const status = String(data?.status ?? '').toLowerCase()
      if (msg?.type === 'task' || msg?.type === 'job') {
        if (status === 'completed' || status === 'done' || status === 'finished' || status === 'failed') {
          window.dispatchEvent(new CustomEvent('refresh-data'))
        }
      }
      if (msg?.type === 'recon_progress') {
        const now = Date.now()
        if (now - lastRefreshRef.current >= debounceMs) {
          lastRefreshRef.current = now
          window.dispatchEvent(new CustomEvent('refresh-data'))
        }
      }
    },
    reconnect: true,
  })
  // Backend schema version, version and db file name come from /gui/health;
  // the status bar shows an em dash until the first successful read.
  useEffect(() => {
    let cancelled = false
    fetchHealth().then((h) => {
      if (cancelled) return
      setSchemaVersion(Number(h?.schema_version ?? 0) || 0)
      if (h?.version) setVersion(String(h.version))
      if (h?.db_name) setDbName(String(h.db_name))
    })
    return () => { cancelled = true }
  }, [fetchHealth, refreshKey])
  // Rate chip reflects the configured global rate limit (settings.rate_limit).
  useEffect(() => {
    if (!user) return
    let cancelled = false
    guiGet('/gui/config').then((r) => {
      if (cancelled) return
      const rl = r?.config?.settings?.rate_limit
      setRateLimit(typeof rl === 'number' ? rl : null)
    }).catch(() => { /* leave placeholder */ })
    return () => { cancelled = true }
  }, [user, guiGet, refreshKey])
  // Status bar values come from the dashboard module's live cards.
  useEffect(() => {
    if (activeProgramId == null) return
    let cancelled = false
    const poll = () => {
      fetchModuleMeta('dashboard', activeProgramId).then((m) => {
        if (cancelled) return
        const cards: Array<{ label: string; value: unknown }> = Array.isArray(m?.cards) ? m.cards : []
        const pick = (label: string) => Number(cards.find((c) => c.label === label)?.value ?? 0)
        const sev: Record<string, number> = {}
        for (const l of ['critical', 'high', 'medium', 'low', 'info']) {
          sev[l] = pick(l) || 0
        }
        setStatus({
          state: m?.status?.state || 'idle',
          queue: pick('Queued'),
          workers: pick('Workers'),
          findingsOpen: pick('Open'),
          findingsBySeverity: sev
        })
      })
    }
    poll()
    const interval = setInterval(poll, 4000)
    return () => { cancelled = true; clearInterval(interval) }
  }, [activeProgramId, refreshKey, fetchModuleMeta])

  // Browser tab title status indicator: show running job count.
  useEffect(() => {
    const baseTitle = 'Enumerator'
    const update = () => {
      const running = status.workers || 0
      const state = status.state || 'idle'
      if (running > 0 || state === 'running' || state === 'busy') {
        document.title = running > 0 ? '(' + running + ' running) ' + baseTitle : '(running) ' + baseTitle
      } else {
        document.title = baseTitle
      }
    }
    update()
  }, [status])
  // Engines running count for the status bar.
  useEffect(() => {
    let cancelled = false
    const poll = () => {
      guiGet('/gui/engines').then((r) => {
        if (cancelled) return
        const rows = Array.isArray(r?.engines) ? r.engines : (Array.isArray(r?.result?.engines) ? r.result.engines : [])
        // An engine is considered running when its binary is installed on disk.
        const running = rows.filter((e: { installed?: boolean }) => e?.installed === true).length
        setEnginesRunning(running)
      }).catch(() => { if (!cancelled) setEnginesRunning(0) })
    }
    poll()
    const interval = setInterval(poll, 4000)
    return () => { cancelled = true; clearInterval(interval) }
  }, [guiGet, refreshKey])

  useEffect(() => {
    // Theme is restored from persisted store state (see appStore.savedTheme);
    // do not read a separate storage key here or it will clobber the saved choice.
    // The server cookie is the source of truth; a stale localStorage user is ignored.
    me().then((u) => setUser(u))
  }, [setUser, me])

  useEffect(() => {
    document.body.dataset.theme = theme
  }, [theme])

  // Load programs for the logged-in session. If no valid project is
  // active, send the user to the project-select page instead of a dialog.
  useEffect(() => {
    if (!user) return
    let cancelled = false
    listPrograms().then((rows) => {
      if (cancelled) return
      setPrograms(rows)
      const stillValid = rows.some((p) => p.id === activeProgramId)
      if (!stillValid) setShowProjectSelect(true)
    }).catch(() => { if (!cancelled) setShowProjectSelect(true) })
    return () => { cancelled = true }
  }, [user, listPrograms, activeProgramId])

  // Track the active project's scope size for the status bar.
  useEffect(() => {
    if (activeProgramId == null) { setScopeCount(0); return }
    let cancelled = false
    fetch(`/api/modules/target/subtabs/scope?program_id=${activeProgramId}`)
      .then((r) => r.json())
      .then((p) => { if (!cancelled) setScopeCount(Array.isArray(p?.data) ? p.data.length : 0) })
      .catch(() => { if (!cancelled) setScopeCount(0) })
    return () => { cancelled = true }
  }, [activeProgramId, showProjectSelect])

  // Parse route: /:mainTab?/:module?/:subtab?
  const pathParts = location.pathname.split('/').filter(Boolean)
  const mainTabId = pathParts[0] || 'overview'
  const moduleId = pathParts[1] || navigation.find(n => n.id === mainTabId)?.modules[0]?.id || 'dashboard'
  const subtabId = pathParts[2]

  // Managed workspaces: keep the active module open as a tab so operators can
  // switch between several assessments without losing their place.
  useEffect(() => {
    if (!user) return
    if (location.pathname === '/') return
    const mainTab = navigation.find(n => n.id === mainTabId)
    const module = moduleMap.get(moduleId)
    if (!mainTab || !module) return
    openWorkspaceTab({
      id: `${mainTabId}:${moduleId}`,
      label: module.label,
      path: location.pathname,
      mainTabId,
      moduleId,
    })
  }, [user, location.pathname, mainTabId, moduleId, openWorkspaceTab])

  const mainTab = navigation.find(n => n.id === mainTabId)
  const module = moduleMap.get(moduleId)

  // Remember where the operator was in each section (scoped per project) so
  // leaving and returning to a top-level tab restores module and subtab.
  // Recorded on navigation only: merely switching projects must not copy the
  // previous project's position into the new project's memory. The first
  // position of a mount (cold load on a deep link) has no previous project
  // in this session, so it is recorded as-is; the transient root URL is
  // never recorded (the cold-load restore below owns it).
  useEffect(() => {
    if (activeProgramId == null) return
    if (location.pathname === '/') return
    if (navProgramRef.current !== activeProgramId) {
      const firstPositionThisMount = navProgramRef.current === null
      navProgramRef.current = activeProgramId
      if (!firstPositionThisMount) return
    }
    rememberNav(`${activeProgramId}:${mainTabId}`, moduleId, subtabId, mainTabId)
    rememberNav(`${activeProgramId}:__last__`, moduleId, subtabId, mainTabId)
  }, [activeProgramId, location.pathname, mainTabId, moduleId, subtabId, rememberNav])

  // Cold load at the root URL: restore the last position for the active
  // project instead of landing on the default dashboard. Runs once per
  // mount; an explicit project choice navigates to /overview/dashboard
  // directly and is unaffected.
  useEffect(() => {
    if (coldRestoreDoneRef.current) return
    if (!user || activeProgramId == null) return
    if (location.pathname !== '/') { coldRestoreDoneRef.current = true; return }
    const last = navMemory[`${activeProgramId}:__last__`]
    coldRestoreDoneRef.current = true
    if (!last?.mainTabId) return
    const tab = navigation.find(n => n.id === last.mainTabId)
    if (!tab) return
    const validIds = tab.modules.map(m => m.id)
    const targetModule = validIds.includes(last.moduleId) ? last.moduleId : validIds[0]
    if (!targetModule) return
    const sub = targetModule === last.moduleId ? last.subtabId : undefined
    navigate(sub ? `/${last.mainTabId}/${targetModule}/${sub}` : `/${last.mainTabId}/${targetModule}`, { replace: true })
  }, [user, activeProgramId, location.pathname, navMemory, navigate])

  // UI-level auth gate: unauthenticated users get the authentication page for
  // the tab/subtab they are trying to reach; authenticated users lacking the
  // required permission get an access-denied page.
  const locationLabel = subtabId
    ? `${mainTab?.label || mainTabId} › ${module?.label || moduleId} › ${subtabId}`
    : `${mainTab?.label || mainTabId} › ${module?.label || moduleId}`
  const required = requiredPermission(mainTabId, moduleId, subtabId)

  if (!user) {
    return (
      <LoginDialog
        onLogin={handleLogin}
        context={{
          title: locationLabel,
          subtitle: 'Sign in to continue to this tab or subtab.'
        }}
      />
    )
  }

  if (!canAccess(user.role, mainTabId, moduleId, subtabId)) {
    return (
      <AccessDenied
        location={locationLabel}
        required={required}
        role={user.role}
        onSwitch={handleSwitchUser}
      />
    )
  }

  // Global screens do not need an active program; self-service account and
  // operator tools must stay reachable before/without project selection.
  const programFree = ['account', 'updater', 'tools', 'reference', 'screenshots', 'jobs', 'catalog', 'backup', 'engines', 'apiexplorer', 'audit', 'health', 'providers'].includes(moduleId)

  if ((showProjectSelect || activeProgramId == null) && !programFree) {
    return (
      <ProjectSelect
        currentProgramId={activeProgramId}
        onChoose={handleProjectChosen}
        onCancel={activeProgramId != null ? () => setShowProjectSelect(false) : undefined}
      />
    )
  }

  return (
    <div className="frame" role="application">
      <TitleBar
        mainTabLabel={mainTab?.label || 'Dashboard'}
        moduleLabel={module?.label || 'Dashboard'}
        version={version || '—'}
        dbName={dbName || '—'}
        userName={user.name}
        userRole={user.role}
      />
      <MenuBar activeTab={mainTabId} onTabChange={handleMainTabChange} />
      <Toolbar
        moduleId={moduleId}
        onAction={handleToolbarAction}
        programs={programs}
        activeProgramId={activeProgramId}
        activeProgramName={activeProgramName}
        onSelectProgram={handleSelectProgram}
        onNewProject={() => setShowProjectSelect(true)}
        userName={user.name}
        userRole={user.role}
        rateLimit={rateLimit}
      />
      <DockLayout
        panels={{
          rail: <Rail
          activeModule={moduleId}
          onQuickLink={handleQuickLink}
          programName={activeProgramName}
          scopeCount={scopeCount}
        />,
          logdock: <LogDock />,
          livetasks: <LiveTaskStrip />,
          recon: <ReconProgress />,
          reportbuilder: <ReportBuilder />,
        }}
        centerContent={
        <main className="content" role="main" ref={contentRef}>
          <WorkspaceTabs
            tabs={workspaceTabs}
            activePath={location.pathname}
            onSelect={(p) => navigate(p)}
            onClose={(p) => {
              closeWorkspaceTab(p)
              // If we closed the active workspace, move to a neighbour.
              if (p === location.pathname) {
                const remaining = workspaceTabs.filter((t) => t.path !== p)
                if (remaining.length > 0) {
                  navigate(remaining[remaining.length - 1].path)
                } else {
                  navigate('/overview/dashboard')
                }
              }
            }}
            onCloseOthers={(p) => closeOtherWorkspaceTabs(p)}
            onCloseAll={() => { closeAllWorkspaceTabs(); navigate('/overview/dashboard') }}
            onReorder={(from, to) => reorderWorkspaceTabs(from, to)}
          />
          <ModuleTabs
            mainTabId={mainTabId}
            activeModule={moduleId}
            onModuleChange={(id) => navigate(`/${mainTabId}/${id}`)}
          />
          {moduleId === 'tools' && (
            <SubTabs
              subtabs={getModule('tools')?.subtabs || []}
              activeId={subtabId || 'proxy'}
              onChange={(id) => navigate(`/system/tools/${id}`)}
              moduleId="tools"
            />
          )}
          {moduleId === 'settings' ? (
            <SettingsScreen subtabId={subtabId} />
          ) : moduleId === 'pipeline' ? (
            <PipelineScreen refreshKey={refreshKey} />
          ) : moduleId === 'reports' ? (
            <ReportsScreen refreshKey={refreshKey} />
          ) : moduleId === 'tasks' ? (
            <TasksScreen refreshKey={refreshKey} />
          ) : moduleId === 'execution-dashboard' ? (
            <ExecutionDashboardScreen refreshKey={refreshKey} />
          ) : moduleId === 'recon' ? (
            <ReconnaissanceWorkspaceScreen />
          ) : moduleId === 'passive-subdomain-discovery' ? (
            <PassiveSubdomainDiscoveryScreen />
          ) : moduleId === 'findings' ? (
            <FindingsScreen refreshKey={refreshKey} />
          ) : moduleId === 'workflows' ? (
            <WorkflowsScreen refreshKey={refreshKey} />
          ) : moduleId === 'workflow-builder' ? (
            <WorkflowBuilderScreen refreshKey={refreshKey} />
          ) : moduleId === 'schedule' ? (
            <ScheduleScreen refreshKey={refreshKey} />
          ) : moduleId === 'integrations' ? (
            <IntegrationsScreen refreshKey={refreshKey} />
          ) : moduleId === 'apikeys' ? (
            <ApiKeysScreen refreshKey={refreshKey} />
          ) : moduleId === 'analytics' ? (
            <AnalyticsScreen refreshKey={refreshKey} />
          ) : moduleId === 'fingerprints' ? (
            <FingerprintsScreen refreshKey={refreshKey} />
          ) : moduleId === 'validate' ? (
            <ValidateScreen refreshKey={refreshKey} />
          ) : moduleId === 'quality' ? (
            <QualityScreen refreshKey={refreshKey} />
          ) : moduleId === 'claims' ? (
            <ClaimsScreen refreshKey={refreshKey} />
          ) : moduleId === 'kb' ? (
            <KbScreen refreshKey={refreshKey} />
          ) : moduleId === 'detection' ? (
            <DetectionScreen refreshKey={refreshKey} />
          ) : moduleId === 'workers' ? (
            <WorkersScreen refreshKey={refreshKey} />
          ) : moduleId === 'attackpath' ? (
            <AttackPathScreen refreshKey={refreshKey} />
          ) : moduleId === 'evidence' ? (
            <EvidenceScreen refreshKey={refreshKey} />
          ) : moduleId === 'updater' ? (
            <UpdaterScreen />
          ) : moduleId === 'backup' ? (
            <BackupScreen refreshKey={refreshKey} />
          ) : moduleId === 'engines' ? (
            <EnginesScreen refreshKey={refreshKey} />
          ) : moduleId === 'screenshots' ? (
            <ScreenshotsScreen refreshKey={refreshKey} />
          ) : moduleId === 'catalog' ? (
            <CatalogScreen refreshKey={refreshKey} />
          ) : moduleId === 'reference' ? (
            <ReferenceScreen />
          ) : moduleId === 'console' ? (
            <ConsoleScreen />
          ) : moduleId === 'runstore' ? (
            <RunStoreScreen refreshKey={refreshKey} />
          ) : moduleId === 'account' ? (
            <AccountScreen refreshKey={refreshKey} />
          ) : moduleId === 'tools' ? (
            <ToolsScreen subtabId={subtabId} />
          ) : moduleId === 'scope-tester' ? (
            <ScopeTesterScreen />
          ) : moduleId === 'apiexplorer' ? (
            <ApiExplorerScreen refreshKey={refreshKey} />
          ) : moduleId === 'jobs' ? (
            <JobInspectorScreen refreshKey={refreshKey} />
          ) : moduleId === 'dedupe' ? (
            <DedupeScreen refreshKey={refreshKey} />
          ) : moduleId === 'intelligence' ? (
            <IntelligenceScreen subtabId={subtabId} refreshKey={refreshKey} />
          ) : moduleId === 'auth-deep' ? (
            <AuthDeepScreen subtabId={subtabId} refreshKey={refreshKey} />
          ) : moduleId === 'browser-runs' ? (
            <BrowserRunsScreen refreshKey={refreshKey} />
          ) : moduleId === 'http-obs' ? (
            <HttpObsScreen refreshKey={refreshKey} />
          ) : moduleId === 'audit' ? (
            <AuditScreen refreshKey={refreshKey} />
          ) : moduleId === 'health' ? (
            <HealthScreen refreshKey={refreshKey} />
          ) : moduleId === 'providers' ? (
            <ProvidersScreen refreshKey={refreshKey} />
          ) : (
            <ErrorBoundary>
              <ModuleScreen
                key={moduleId}
                moduleId={moduleId}
                subtabId={subtabId}
                mainTabId={mainTabId}
                refreshKey={refreshKey}
              />
            </ErrorBoundary>
          )}
        </main>
        }
      />
      <StatusBar
        state={status.state as 'running' | 'idle' | 'paused' | 'done'}
        queue={status.queue}
        workers={status.workers}
        scopeCount={scopeCount}
        findingsOpen={status.findingsOpen}
        findingsBySeverity={status.findingsBySeverity}
        modulePath={`${mainTab?.label || 'Dashboard'} › ${module?.label || 'Dashboard'}`}
        schemaVersion={schemaVersion}
        projectName={activeProgramName || ''}
        enginesRunning={enginesRunning}
      />
      <GlobalSearch />
      <CommandPalette />
      <BookmarksDialog open={showBookmarks} onClose={() => setShowBookmarks(false)} navigate={navigate} moduleId={moduleId} />
      <ScanMiniPlayer />
      {/* ReportBuilder is now a dock panel */}
      {showComparison && <ComparisonView moduleId={moduleId} subtabId={subtabId} onClose={() => setShowComparison(false)} />}
      <WorkspacePresetsDialog open={showPresets} onClose={() => setShowPresets(false)} />
      <KeyboardShortcuts />
      <Notifications />
      <Toasts />
      {showHistory && <HistoryDialog onClose={() => setShowHistory(false)} />}
    </div>
  )

  function handleLogin(userData: { name: string; role: string }) {
    useAppStore.getState().setUser(userData)
    // Always land on the project picker after a fresh login so the operator
    // chooses which engagement to open before reaching the dashboard.
    setShowProjectSelect(true)
  }

  async function handleSwitchUser() {
    await logout()
    localStorage.removeItem('user')
    setActiveProgram(null, null)
    useAppStore.getState().setUser(null)
  }

  function handleProjectChosen(pid: number, name: string) {
    setActiveProgram(pid, name)
    setShowProjectSelect(false)
    listPrograms().then(setPrograms).catch(() => {})
    navigate('/overview/dashboard')
  }

  function handleSelectProgram(id: number, name: string) {
    setActiveProgram(id, name)
  }

  function handleMainTabChange(tabId: string) {
    const tab = navigation.find(n => n.id === tabId)
    const validIds = tab?.modules.map((m) => m.id) || []
    const mem = navMemory[`${activeProgramId ?? 0}:${tabId}`]
    const targetModule = mem && validIds.includes(mem.moduleId) ? mem.moduleId : validIds[0] || 'dashboard'
    if (mem && targetModule === mem.moduleId && mem.subtabId) {
      navigate(`/${tabId}/${targetModule}/${mem.subtabId}`)
    } else {
      navigate(`/${tabId}/${targetModule}`)
    }
  }

  function handleQuickLink(link: string) {
    const [tab, mod] = link.split(':')
    if (tab && mod) {
      navigate(`/${tab}/${mod}`)
    }
  }

  async function handleToolbarAction(action: string) {
    if (action === 'logout') {
      await logout()
      localStorage.removeItem('user')
      setActiveProgram(null, null)
      useAppStore.getState().setUser(null)
      return
    }
    if (action === 'settings') {
      navigate('/system/settings')
      return
    }
    if (action === 'search') {
      window.dispatchEvent(new CustomEvent('open-search'))
      return
    }
    if (action === 'reset-layout') {
      window.dispatchEvent(new CustomEvent('reset-dock-layout'))
      notify('info', 'Layout', 'Dock layout reset to default')
      return
    }
    if (action === 'notifications') {
      window.dispatchEvent(new CustomEvent('open-notifications'))
      return
    }
    if (action === 'toggle-report-builder') {
      window.dispatchEvent(new CustomEvent('toggle-report-builder'))
      return
    }
    if (action === 'bookmarks') {
      setShowBookmarks(true)
      return
    }
    if (action === 'compare') {
      setShowComparison((v) => !v)
      return
    }
    if (action === 'Refresh') {
      setRefreshKey((k) => k + 1)
      notify('info', 'Refresh', 'Reloaded module data')
      return
    }
    if (action === 'Clear') {
      window.dispatchEvent(new CustomEvent('clear-logs'))
      notify('info', 'Clear', 'Cleared the event log')
      return
    }
    if (action === 'History') {
      setShowHistory(true)
      return
    }
    if (action === 'Export') {
      if (activeProgramId == null) { notify('warning', 'Export', 'No project selected'); return }
      try {
        const data = await exportProgram(activeProgramId)
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = `program-${activeProgramId}-export.json`
        a.click()
        URL.revokeObjectURL(url)
        notify('success', 'Export', `Exported ${activeProgramName || 'project'}`)
      } catch (e) {
        notify('error', 'Export', errorText(e, 'Export failed'))
      }
      return
    }
    if (action === 'Pause') {
      try { await queueControl('pause'); notify('info', 'Pause', 'Queue paused') }
      catch (e) { notify('error', 'Pause', errorText(e, 'Failed')) }
      return
    }
    if (action === 'Resume') {
      try { await queueControl('resume'); notify('info', 'Resume', 'Queue resumed') }
      catch (e) { notify('error', 'Resume', errorText(e, 'Failed')) }
      return
    }
    if (action === 'Stop') {
      try { await queueControl('cancel'); notify('warning', 'Stop', 'Cancelled queued jobs') }
      catch (e) { notify('error', 'Stop', errorText(e, 'Failed')) }
      setRefreshKey((k) => k + 1)
      return
    }
    if (action === 'Start' || (module?.primary_action && action === module.primary_action)) {
      const act = module?.primary_action
      if (!act) { notify('warning', 'Start', 'No runnable action for this module'); return }
      try {
        const meta = await fetchModuleMeta(moduleId, activeProgramId)
        const target = meta?.config?.target
        const extra = typeof target === 'string' && target.trim()
          ? { root: target.trim() }
          : undefined
        const res = await runModuleAction(moduleId, act, activeProgramId, extra)
        if (res?.status === 'ok' && res.background && res.job_id != null) {
          notify('info', act, `${module?.label || moduleId}: queued (task #${res.job_id})`)
          let finalStatus = 'running'
          for (let i = 0; i < 150; i++) {
            await new Promise((resolve) => setTimeout(resolve, 2000))
            try {
              const response = await getJob(res.job_id)
              const status = response?.job?.status
              if (status && TERMINAL_JOB_STATUSES.has(status)) {
                finalStatus = status
                break
              }
            } catch {
              // Keep polling across transient status endpoint failures.
            }
          }
          if (finalStatus === 'completed' || finalStatus === 'done') {
            notify('success', act, `${module?.label || moduleId}: ${act} completed`)
          } else if (finalStatus === 'failed' || finalStatus === 'dead') {
            notify('error', act, `${module?.label || moduleId}: ${act} failed`)
          } else if (finalStatus === 'cancelled') {
            notify('warning', act, `${module?.label || moduleId}: ${act} cancelled`)
          } else {
            notify('info', act, `${module?.label || moduleId}: ${act} still running`)
          }
        } else if (res?.status === 'ok') {
          notify('success', act, `${module?.label || moduleId}: ${act} completed`)
        } else if (res?.status === 'unsupported') {
          notify('warning', act, 'No backend action configured')
        } else {
          notify('error', act, `Failed (HTTP ${res?.http_status ?? 'error'})`)
        }
        setRefreshKey((k) => k + 1)
      } catch (e) {
        notify('error', act, errorText(e, 'Action failed'))
      }
      return
    }
    notify('info', action, `No handler for "${action}"`)
  }
}

export default App