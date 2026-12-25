import { useState, useEffect, useCallback } from 'react'

export interface WorkspaceTab {
  id: string
  label: string
  path: string
  mainTabId: string
  moduleId: string
}

const STORAGE_KEY = 'enumerator.workspaceTabs.v1'

function loadTabs(): WorkspaceTab[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed)) {
      return parsed.filter((t) => t && typeof t.path === 'string' && typeof t.id === 'string')
    }
  } catch { /* ignore corrupt storage */ }
  return []
}

export function useWorkspaceTabs() {
  const [tabs, setTabs] = useState<WorkspaceTab[]>(() => loadTabs())

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(tabs)) } catch { /* ignore */ }
  }, [tabs])

  const openTab = useCallback((tab: WorkspaceTab) => {
    setTabs((prev) => {
      const idx = prev.findIndex((t) => t.id === tab.id)
      if (idx >= 0) {
        const next = [...prev]
        next[idx] = { ...next[idx], ...tab }
        return next
      }
      return [...prev, tab]
    })
  }, [])

  const closeTab = useCallback((path: string) => {
    setTabs((prev) => prev.filter((t) => t.path !== path))
  }, [])

  const closeOthers = useCallback((path: string) => {
    setTabs((prev) => prev.filter((t) => t.path === path))
  }, [])

  const reorderTabs = useCallback((fromPath: string, toPath: string) => {
    setTabs((prev) => {
      const fromIdx = prev.findIndex((t) => t.path === fromPath)
      const toIdx = prev.findIndex((t) => t.path === toPath)
      if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) return prev
      const next = [...prev]
      const [moved] = next.splice(fromIdx, 1)
      next.splice(toIdx, 0, moved)
      return next
    })
  }, [])

  const applyTabs = useCallback((next: WorkspaceTab[]) => {
    setTabs(Array.isArray(next) ? next.filter((t) => t && typeof t.path === 'string' && typeof t.id === 'string') : [])
  }, [])

  const closeAll = useCallback(() => setTabs([]), [])

  return { tabs, openTab, closeTab, closeOthers, closeAll, reorderTabs, applyTabs }
}