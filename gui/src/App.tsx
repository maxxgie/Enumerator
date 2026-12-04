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
import { GlobalSearch } from './components/GlobalSearch'
import { Notifications } from './components/Notifications'
import { useAppStore } from './store/appStore'

const moduleMap = new Map(modules.map(m => [m.id, m]))

function App() {
  const { user, theme, setTheme, initialize } = useAppStore()
  const location = useLocation()
  const navigate = useNavigate()
  const [setupComplete, setSetupComplete] = useState(() => localStorage.getItem('setupComplete') === 'true')

  useEffect(() => {
    initialize()
    const savedTheme = localStorage.getItem('theme') || 'light'
    setTheme(savedTheme as 'light' | 'dark')
    document.body.dataset.theme = savedTheme
  }, [initialize, setTheme])

  useEffect(() => {
    document.body.dataset.theme = theme
  }, [theme])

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
      />
      <div className="workspace">
        <Rail
          activeModule={moduleId}
          onQuickLink={handleQuickLink}
        />
        <main className="content" role="main">
          {moduleId === 'settings' ? (
            <SettingsScreen />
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
        scopeCount={1284}
        findingsOpen={61}
        modulePath={`${mainTab?.label} › ${module?.label}`}
        schemaVersion={32}
      />
      <GlobalSearch />
      <Notifications />
    </div>
  )

  function handleLogin(userData: { name: string; role: string }) {
    useAppStore.getState().setUser(userData)
  }

  function handleSetupComplete() {
    localStorage.setItem('setupComplete', 'true')
    setSetupComplete(true)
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
    console.log('Toolbar action:', action)
  }
}

export default App