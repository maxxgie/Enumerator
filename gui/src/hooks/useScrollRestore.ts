import { useCallback, useEffect, useRef } from 'react'
import { useLocation } from 'react-router-dom'

const STORAGE_PREFIX = 'scroll.pos.'

function readScroll(key: string): { top: number; left: number } | null {
  try {
    const raw = localStorage.getItem(STORAGE_PREFIX + key)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed.top === 'number') return parsed
  } catch { /* ignore */ }
  return null
}

function writeScroll(key: string, top: number, left: number) {
  try { localStorage.setItem(STORAGE_PREFIX + key, JSON.stringify({ top, left })) } catch { /* ignore */ }
}

/**
 * Persist and restore scroll position of a container element.
 * Keyed by the current route so each module remembers its scroll.
 */
export function useScrollRestore(containerRef: React.RefObject<HTMLElement>) {
  const location = useLocation()
  const key = location.pathname
  const saveTimer = useRef<number | null>(null)

  // Restore on mount / route change.
  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const pos = readScroll(key)
    if (pos) {
      // Defer to allow content to render.
      const t = setTimeout(() => {
        if (el) { el.scrollTop = pos.top; el.scrollLeft = pos.left }
      }, 50)
      return () => clearTimeout(t)
    }
    return
  }, [key, containerRef])

  // Save on scroll (debounced).
  const handleScroll = useCallback(() => {
    const el = containerRef.current
    if (!el) return
    if (saveTimer.current) window.clearTimeout(saveTimer.current)
    saveTimer.current = window.setTimeout(() => {
      writeScroll(key, el.scrollTop, el.scrollLeft)
    }, 200)
  }, [key, containerRef])

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    el.addEventListener('scroll', handleScroll, { passive: true })
    return () => el.removeEventListener('scroll', handleScroll)
  }, [handleScroll, containerRef])

  // Save on unmount / route change.
  useEffect(() => {
    return () => {
      const el = containerRef.current
      if (el) writeScroll(key, el.scrollTop, el.scrollLeft)
    }
  }, [key, containerRef])
}
