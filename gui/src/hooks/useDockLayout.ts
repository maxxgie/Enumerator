import { useCallback, useEffect, useState } from 'react'

export type DockRegion = 'top' | 'left' | 'center' | 'right' | 'bottom'

export type DockLayout = Record<DockRegion, string[]>

const STORAGE_KEY = 'dock.layout.v1'

const DEFAULT_LAYOUT: DockLayout = {
  top: [],
  left: ['rail'],
  center: ['content'],
  right: [],
  bottom: ['livetasks', 'logdock'],
}

function readStored(): DockLayout | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      const regions: DockRegion[] = ['top', 'left', 'center', 'right', 'bottom']
      const out: DockLayout = { top: [], left: [], center: [], right: [], bottom: [] }
      for (const r of regions) {
        if (Array.isArray(parsed[r])) out[r] = parsed[r].filter((x: unknown) => typeof x === 'string')
      }
      // Ensure content always stays in center.
      if (!out.center.includes('content')) out.center.unshift('content')
      return out
    }
  } catch { /* ignore */ }
  return null
}

export function useDockLayout() {
  const [layout, setLayout] = useState<DockLayout>(() => readStored() ?? { ...DEFAULT_LAYOUT, top: [...DEFAULT_LAYOUT.top], left: [...DEFAULT_LAYOUT.left], center: [...DEFAULT_LAYOUT.center], right: [...DEFAULT_LAYOUT.right], bottom: [...DEFAULT_LAYOUT.bottom] })
  const [dragging, setDragging] = useState<string | null>(null)

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(layout)) } catch { /* ignore */ }
  }, [layout])

  const movePanel = useCallback((panelId: string, target: DockRegion) => {
    setLayout((prev) => {
      const next: DockLayout = { top: [], left: [], center: [], right: [], bottom: [] }
      for (const r of ['top', 'left', 'center', 'right', 'bottom'] as DockRegion[]) {
        next[r] = prev[r].filter((id) => id !== panelId)
      }
      // Content cannot leave center.
      if (panelId === 'content') {
        next.center = ['content', ...next.center.filter((id) => id !== 'content')]
        return next
      }
      if (target === 'center') {
        // Docking a panel into center: place above content.
        next.center = [panelId, ...next.center.filter((id) => id !== panelId)]
      } else {
        next[target] = [...next[target], panelId]
      }
      if (!next.center.includes('content')) next.center.push('content')
      return next
    })
  }, [])

  const resetLayout = useCallback(() => {
    setLayout({ top: [...DEFAULT_LAYOUT.top], left: [...DEFAULT_LAYOUT.left], center: [...DEFAULT_LAYOUT.center], right: [...DEFAULT_LAYOUT.right], bottom: [...DEFAULT_LAYOUT.bottom] })
  }, [])

  return { layout, dragging, setDragging, movePanel, resetLayout }
}
