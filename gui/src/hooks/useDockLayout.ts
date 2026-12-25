import { useCallback, useEffect, useState } from 'react'

export type DockRegion = 'top' | 'left' | 'center' | 'right' | 'bottom'

export interface RegionSizes {
  /** Percentages for each panel in this region, sum to ~100. */
  sizes: number[]
  /** Optional initial size if only one panel (unused if >1 panel). */
  defaultSize?: number
}

/** Full dock layout: panel order per region + per-region resize sizes. */
export type DockLayout = Record<DockRegion, { panels: string[]; sizes: number[] }>

const STORAGE_KEY = 'dock.layout.v1'

const DEFAULT_LAYOUT: DockLayout = {
  top: { panels: [], sizes: [] },
  left: { panels: ['rail'], sizes: [100] },
  center: { panels: ['content'], sizes: [100] },
  right: { panels: [], sizes: [] },
  bottom: { panels: ['livetasks', 'logdock'], sizes: [50, 50] },
}

function readStored(): DockLayout | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      const regions: DockRegion[] = ['top', 'left', 'center', 'right', 'bottom']
      const out: DockLayout = {} as DockLayout
      for (const r of regions) {
        if (parsed[r]) {
          out[r] = {
            panels: Array.isArray(parsed[r].panels) ? parsed[r].panels.filter((x: unknown) => typeof x === 'string') : [],
            sizes: Array.isArray(parsed[r].sizes) ? parsed[r].sizes.map((n: unknown) => Number(n)).filter((n: number) => !isNaN(n)) : [100],
          }
        } else {
          out[r] = { panels: [], sizes: [] }
        }
      }
      // Ensure every region has at least one size entry.
      for (const r of regions) {
        if (out[r].sizes.length === 0) out[r].sizes = [100]
        if (out[r].sizes.length === 1 && out[r].panels.length > 1) {
          // Distribute equally.
          const per = (100 / out[r].panels.length).toFixed(1)
          out[r].sizes = Array(out[r].panels.length).fill(Number(per))
        }
      }
      // Ensure center always has 'content'.
      if (!out.center.panels.includes('content')) out.center.panels.unshift('content')
      if (out.center.sizes.length === 0 || out.center.sizes.length < out.center.panels.length) {
        const per = (100 / Math.max(out.center.panels.length, 1)).toFixed(1)
        out.center.sizes = Array(out.center.panels.length).fill(Number(per))
      }
      return out
    }
  } catch { /* ignore */ }
  return null
}

function writeStored(layout: DockLayout) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(layout))
  } catch {
    /* ignore quota / privacy errors */
  }
}

export function useDockLayout() {
  const [layout, setLayout] = useState<DockLayout>(() => {
    const stored = readStored()
    if (stored) return stored
    return { ...DEFAULT_LAYOUT }
  })
  const [dragging, setDragging] = useState<{ region: DockRegion; handleIndex: number } | null>(null)
  const [overRegion, setOverRegion] = useState<DockRegion | null>(null)

  // Persist on every change.
  useEffect(() => {
    writeStored(layout)
  }, [layout])

  const movePanel = useCallback((panelId: string, targetRegion: DockRegion) => {
    setLayout((prev) => {
      const next: DockLayout = {
        top: { panels: [...prev.top.panels], sizes: [...prev.top.sizes] },
        left: { panels: [...prev.left.panels], sizes: [...prev.left.sizes] },
        center: { panels: [...prev.center.panels], sizes: [...prev.center.sizes] },
        right: { panels: [...prev.right.panels], sizes: [...prev.right.sizes] },
        bottom: { panels: [...prev.bottom.panels], sizes: [...prev.bottom.sizes] },
      }
      // Remove panel from current region.
      for (const r of ['top', 'left', 'center', 'right', 'bottom'] as DockRegion[]) {
        const idx = next[r].panels.indexOf(panelId)
        if (idx >= 0) {
          next[r].panels.splice(idx, 1)
          next[r].sizes.splice(idx, 1)
        }
      }
      // Content cannot leave center.
      if (panelId === 'content') {
        // Ensure content stays in center and sizes match panels.
        next.center.panels = ['content', ...next.center.panels.filter((p) => p !== 'content')]
        // Rebalance sizes to match panel count.
        const targetCount = Math.max(next.center.panels.length, 1)
        if (next.center.sizes.length !== targetCount) {
          const per = (100 / targetCount).toFixed(1)
          next.center.sizes = Array(targetCount).fill(Number(per))
        }
        return next
      }
      // Docking into target region.
      if (targetRegion === 'center') {
        // Insert above content.
        const insertIdx = next.center.panels.findIndex((p) => p === 'content')
        if (insertIdx >= 0) {
          next.center.panels.splice(insertIdx, 0, panelId)
          // Rebalance sizes.
          const targetCount = next.center.panels.length
          const per = (100 / targetCount).toFixed(1)
          next.center.sizes = Array(targetCount).fill(Number(per))
        } else {
          next.center.panels.unshift(panelId)
          const targetCount = next.center.panels.length
          const per = (100 / targetCount).toFixed(1)
          next.center.sizes = Array(targetCount).fill(Number(per))
        }
      } else {
        // Append to target region, extending sizes array.
        const target = next[targetRegion]
        target.panels.push(panelId)
        // If we now have more panels than sizes, initialize new size as remaining / count.
        if (target.sizes.length < target.panels.length) {
          const remainingPct = 100 - target.sizes.reduce((a, b) => a + b, 0)
          const newSize = Math.max(0, Math.round(remainingPct / (target.panels.length - target.sizes.length)))
          target.sizes.push(newSize)
        }
        // Rebalance: redistribute so total is 100.
        const total = target.sizes.reduce((a, b) => a + b, 0)
        if (total > 0 && total !== 100) {
          const factor = 100 / total
          target.sizes = target.sizes.map((s) => Math.round(s * factor))
        }
      }
      return next
    })
  }, [])

  const resetLayout = useCallback(() => {
    setLayout({ ...DEFAULT_LAYOUT })
  }, [])

  return {
    layout,
    dragging,
    setDragging,
    overRegion,
    setOverRegion,
    movePanel,
    resetLayout,
    setLayout,
  }
}
