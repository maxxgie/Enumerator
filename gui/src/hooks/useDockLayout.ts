import { useCallback, useEffect, useState } from 'react'

export type DockRegion = 'top' | 'left' | 'center' | 'right' | 'bottom'

export interface RegionPanels { panels: string[]; sizes: number[] }

/** Full dock layout: panel order + per-region resize sizes + region boundary sizes. */
export type DockLayout = {
  regions: Record<DockRegion, RegionPanels>
  /** Boundary sizes as percentages of the container (0-40). */
  boundaries: { left: number; right: number; top: number; bottom: number }
}

const STORAGE_KEY = 'dock.layout.v1'

const DEFAULT_LAYOUT: DockLayout = {
  regions: {
    top: { panels: [], sizes: [] },
    left: { panels: [], sizes: [] },
    center: { panels: ['content'], sizes: [100] },
    right: { panels: [], sizes: [] },
    bottom: { panels: ['livetasks', 'logdock'], sizes: [50, 50] },
  },
  boundaries: { left: 0, right: 0, top: 0, bottom: 28 },
}

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n))
}

function readStored(): DockLayout | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      const regions: DockRegion[] = ['top', 'left', 'center', 'right', 'bottom']
      const out: DockLayout = { regions: {} as any, boundaries: { ...DEFAULT_LAYOUT.boundaries } }
      if (parsed.regions) {
        for (const r of regions) {
          const src = parsed.regions[r]
          if (src) {
            out.regions[r] = {
              panels: Array.isArray(src.panels) ? src.panels.filter((x: unknown) => typeof x === 'string' && x !== 'rail') : [],
              sizes: Array.isArray(src.sizes) ? src.sizes.map((n: unknown) => Number(n)).filter((n: number) => !isNaN(n)) : [],
            }
          } else {
            out.regions[r] = { panels: [], sizes: [] }
          }
        }
      } else {
        // Backwards compat: old format had top/left/center/right/bottom directly.
        for (const r of regions) {
          const src = parsed[r]
          if (src && Array.isArray(src.panels)) {
            out.regions[r] = { panels: src.panels.filter((x: unknown) => x !== 'rail'), sizes: src.sizes ?? [] }
          } else if (Array.isArray(src)) {
            out.regions[r] = { panels: src, sizes: [] }
          } else {
            out.regions[r] = { panels: [], sizes: [] }
          }
        }
      }
      // Boundaries.
      if (parsed.boundaries) {
        out.boundaries = {
          left: clamp(Number(parsed.boundaries.left ?? DEFAULT_LAYOUT.boundaries.left), 0, 45),
          right: clamp(Number(parsed.boundaries.right ?? DEFAULT_LAYOUT.boundaries.right), 0, 45),
          top: clamp(Number(parsed.boundaries.top ?? DEFAULT_LAYOUT.boundaries.top), 0, 45),
          bottom: clamp(Number(parsed.boundaries.bottom ?? DEFAULT_LAYOUT.boundaries.bottom), 0, 45),
        }
      }
      // Normalize: ensure each region has at least one size entry matching panel count.
      for (const r of regions) {
        const rp = out.regions[r]
        if (rp.sizes.length === 0) rp.sizes = rp.panels.length > 0 ? Array(rp.panels.length).fill(100 / rp.panels.length) : [100]
        if (rp.sizes.length < rp.panels.length) {
          const remaining = 100 - rp.sizes.reduce((a, b) => a + b, 0)
          while (rp.sizes.length < rp.panels.length) rp.sizes.push(Math.max(0, remaining / (rp.panels.length - rp.sizes.length)))
        }
        if (rp.sizes.length > rp.panels.length) rp.sizes = rp.sizes.slice(0, rp.panels.length)
        if (rp.panels.length === 0) rp.sizes = []
      }
      // Ensure center always has 'content'.
      if (!out.regions.center.panels.includes('content')) out.regions.center.panels.unshift('content')
      if (out.regions.center.sizes.length < out.regions.center.panels.length) {
        const per = 100 / out.regions.center.panels.length
        out.regions.center.sizes = Array(out.regions.center.panels.length).fill(per)
      }
      // Collapse boundaries for empty regions.
      if (out.regions.left.panels.length === 0) out.boundaries.left = 0
      if (out.regions.right.panels.length === 0) out.boundaries.right = 0
      if (out.regions.top.panels.length === 0) out.boundaries.top = 0
      if (out.regions.bottom.panels.length === 0) out.boundaries.bottom = 0
      return out
    }
  } catch { /* ignore */ }
  return null
}

export function useDockLayout() {
  const [layout, setLayout] = useState<DockLayout>(() => {
    const stored = readStored()
    return stored ?? { regions: { ...DEFAULT_LAYOUT.regions }, boundaries: { ...DEFAULT_LAYOUT.boundaries } }
  })
  const [dragging, setDragging] = useState<{ panelId: string } | null>(null)
  const [overRegion, setOverRegion] = useState<DockRegion | null>(null)

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(layout)) } catch { /* ignore */ }
  }, [layout])

  const movePanel = useCallback((panelId: string, targetRegion: DockRegion) => {
    setLayout((prev) => {
      const next: DockLayout = {
        regions: {
          top: { panels: [...prev.regions.top.panels], sizes: [...prev.regions.top.sizes] },
          left: { panels: [...prev.regions.left.panels], sizes: [...prev.regions.left.sizes] },
          center: { panels: [...prev.regions.center.panels], sizes: [...prev.regions.center.sizes] },
          right: { panels: [...prev.regions.right.panels], sizes: [...prev.regions.right.sizes] },
          bottom: { panels: [...prev.regions.bottom.panels], sizes: [...prev.regions.bottom.sizes] },
        },
        boundaries: { ...prev.boundaries },
      }
      // Remove panel from current region.
      for (const r of ['top', 'left', 'center', 'right', 'bottom'] as DockRegion[]) {
        const idx = next.regions[r].panels.indexOf(panelId)
        if (idx >= 0) {
          next.regions[r].panels.splice(idx, 1)
          next.regions[r].sizes.splice(idx, 1)
        }
      }
      // Content cannot leave center.
      if (panelId === 'content') {
        next.regions.center.panels = ['content', ...next.regions.center.panels.filter((p) => p !== 'content')]
        const per = 100 / next.regions.center.panels.length
        next.regions.center.sizes = Array(next.regions.center.panels.length).fill(per)
        return next
      }
      // Docking into target region.
      if (targetRegion === 'center') {
        const insertIdx = next.regions.center.panels.findIndex((p) => p === 'content')
        if (insertIdx >= 0) {
          next.regions.center.panels.splice(insertIdx, 0, panelId)
        } else {
          next.regions.center.panels.unshift(panelId)
        }
        const per = 100 / next.regions.center.panels.length
        next.regions.center.sizes = Array(next.regions.center.panels.length).fill(per)
      } else {
        next.regions[targetRegion].panels.push(panelId)
        // Initialize size for new panel.
        const target = next.regions[targetRegion]
        if (target.sizes.length < target.panels.length) {
          target.sizes.push(100 / target.panels.length)
        }
        // Rebalance.
        const total = target.sizes.reduce((a, b) => a + b, 0)
        if (total > 0 && Math.abs(total - 100) > 0.5) {
          const factor = 100 / total
          target.sizes = target.sizes.map((s) => Math.round(s * factor * 10) / 10)
        }
        // Ensure boundary is non-zero when panels exist.
        if (targetRegion === 'left' && next.boundaries.left === 0) next.boundaries.left = 18
        if (targetRegion === 'right' && next.boundaries.right === 0) next.boundaries.right = 18
        if (targetRegion === 'top' && next.boundaries.top === 0) next.boundaries.top = 12
        if (targetRegion === 'bottom' && next.boundaries.bottom === 0) next.boundaries.bottom = 18
      }
      // Collapse boundaries for empty regions.
      if (next.regions.left.panels.length === 0) next.boundaries.left = 0
      if (next.regions.right.panels.length === 0) next.boundaries.right = 0
      if (next.regions.top.panels.length === 0) next.boundaries.top = 0
      if (next.regions.bottom.panels.length === 0) next.boundaries.bottom = 0
      return next
    })
  }, [])

  const setBoundary = useCallback((side: 'left' | 'right' | 'top' | 'bottom', value: number) => {
    setLayout((prev) => ({
      ...prev,
      boundaries: { ...prev.boundaries, [side]: clamp(value, 0, 45) },
    }))
  }, [])

  const setRegionSizes = useCallback((region: DockRegion, sizes: number[]) => {
    setLayout((prev) => ({
      ...prev,
      regions: { ...prev.regions, [region]: { ...prev.regions[region], sizes } },
    }))
  }, [])

  const resetLayout = useCallback(() => {
    setLayout({ regions: { ...DEFAULT_LAYOUT.regions }, boundaries: { ...DEFAULT_LAYOUT.boundaries } })
  }, [])

  return {
    layout,
    dragging,
    setDragging,
    overRegion,
    setOverRegion,
    movePanel,
    setBoundary,
    setRegionSizes,
    resetLayout,
    setLayout,
  }
}
