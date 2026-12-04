import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { navigation, modules } from './data/navigation'
import { TitleBar } from './components/TitleBar'
import { MenuBar } from './components/MenuBar'
import { Toolbar } from './components/Toolbar'
import { Rail } from './components/Rail'
import { LogDock } from './components/LogDock'
import { StatusBar } from './components/StatusBar'
import { ModuleScreen } from './components/ModuleScreen'
import SettingsScreen from './components/SettingsScreen'
import { LoginDialog } from './components/LoginDialog'
import { SetupDialog } from './components/SetupDialog'
import { ProjectDialog } from './components/ProjectDialog'
import { GlobalSearch } from './components/GlobalSearch'
import { Notifications } from './components/Notifications'
import { useAppStore } from './store/appStore'
import { useApi } from './hooks/useApi'

const moduleMap = new Map(modules.map(m => [m.id, m]))

function App() {
  const { user, theme, setTheme, initialize, activeProgramId, activeProgramName, setActiveProgram } = useAppStore()
  const { listPrograms } = useApi()
  const location = useLocation()
  const navigate = useNavigate()
  const [setupComplete, setSetupComplete] = useState(() => localStorage.getItem('setupComplete') === 'true')
  const [programs, setPrograms] = useState<any[]>([])
  const [showProjectDialog, setShowProjectDialog] = useState(false)
  const [scopeCount, setScopeCount] = useState(0)

  useEffect(() => {
    initialize()
    const savedTheme = localStorage.getItem('theme') || 'light'
    setTheme(savedTheme as 'light' | 'dark')
    document.body.dataset.theme = savedTheme
  }, [initialize, setTheme])

  useEffect(() => {
    document.body.dataset.theme = theme
  }, [theme])

  // Load programs for the logged-in session and ensure an active project.
  useEffect(() => {
    if (!user) return
    let cancelled = false
    listPrograms().then((rows) => {
      if (cancelled) return
      setPrograms(rows)
      const stillValid = rows.some((p) => p.id === activeProgramId)
      if (!stillValid) {
        if (rows.length) setActiveProgram(rows[0].id, rows[0].name)
        else setShowProjectDialog(true)
      }
    }).catch(() => { if (!cancelled) setShowProjectDialog(true) })
    return () => { cancelled = true }
  }, [user, listPrograms, setActiveProgram, activeProgramId])

  // Track the active project's scope size for the status bar.
  useEffect(() => {
    if (activeProgramId == null) { setScopeCount(0); return }
    let cancelled = false
    fetch(`/api/modules/target/subtabs/scope?program_id=${activeProgramId}`)
      .then((r) => r.json())
      .then((p) => { if (!cancelled) setScopeCount(Array.isArray(p?.data) ? p.data.length : 0) })
      .catch(() => { if (!cancelled) setScopeCount(0) })
    return () => { cancelled = true }
  }, [activeProgramId, showProjectDialog])

  // Parse route: /:mainTab?/:module?/:subtab?
  const pathParts = location.pathname.split('/').filter(Boolean)
  const mainTabId = pathParts[0] || 'overview'
  const moduleId = pathParts[1] || navigation.find(n => n.id === mainTabId)?.modules[0]?.id || 'dashboard'
  const subtabId = pathParts[2]

  const mainTab = navigation.find(n => n.id === mainTabId)
  const module = moduleMap.get(moduleId)

  if (!user) {
    return <LoginDialog onLogin={handleLogin} />
  }

  const isFirstRun = !setupComplete
  if (isFirstRun) {
    return <SetupDialog onComplete={handleSetupComplete} />
  }

  return (
    <div className="frame" role="application">
      <TitleBar
        mainTabLabel={mainTab?.label || 'Dashboard'}
        moduleLabel={module?.label || 'Dashboard'}
        version="0.5.0"
        dbName="scanner.db"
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
        onNewProject={() => setShowProjectDialog(true)}
      />
      <div className="workspace">
        <Rail
          activeModule={moduleId}
          onQuickLink={handleQuickLink}
        />
        <main className="content" role="main">
          {moduleId === 'settings' ? (
            <SettingsScreen subtabId={subtabId} />
          ) : (
            <ModuleScreen
              moduleId={moduleId}
              subtabId={subtabId}
              mainTabId={mainTabId}
            />
          )}
        </main>
      </div>
      <LogDock />
      <StatusBar
        state="idle"
        queue={0}
        workers={4}
        scopeCount={scopeCount}
        findingsOpen={0}
        modulePath={`${mainTab?.label || 'Dashboard'} › ${module?.label || 'Dashboard'}`}
        schemaVersion={32}
      />
      <GlobalSearch />
      <Notifications />
      {showProjectDialog && (
        <ProjectDialog
          onCreated={handleProjectCreated}
          onCancel={programs.length ? () => setShowProjectDialog(false) : undefined}
        />
      )}
    </div>
  )

  function handleLogin(userData: { name: string; role: string }) {
    useAppStore.getState().setUser(userData)
  }

  function handleSetupComplete() {
    localStorage.setItem('setupComplete', 'true')
    setSetupComplete(true)
  }

  function handleProjectCreated(pid: number | null, name: string) {
    setActiveProgram(pid, name)
    setShowProjectDialog(false)
    listPrograms().then(setPrograms).catch(() => {})
  }

  function handleSelectProgram(id: number, name: string) {
    setActiveProgram(id, name)
  }

  function handleMainTabChange(tabId: string) {
    const firstModule = navigation.find(n => n.id === tabId)?.modules[0]?.id || 'dashboard'
    navigate(`/${tabId}/${firstModule}`)
  }

  function handleQuickLink(link: string) {
    const [tab, mod] = link.split(':')
    if (tab && mod) {
      navigate(`/${tab}/${mod}`)
    }
  }

  function handleToolbarAction(action: string) {
    if (action === 'logout') {
      useAppStore.getState().setUser(null)
      return
    }
    if (action === 'settings') {
      navigate('/system/settings')
      return
    }
    console.log('Toolbar action:', action)
  }
}

export default App