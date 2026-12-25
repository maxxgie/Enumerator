import { useCallback, useEffect, useState } from 'react'
import { useLocation } from 'react-router-dom'

const STORAGE_PREFIX = 'selection.id.'

function readSelection(key: string): string | null {
  try { return localStorage.getItem(STORAGE_PREFIX + key) } catch { return null }
}

function writeSelection(key: string, value: string | null) {
  try {
    if (value == null) localStorage.removeItem(STORAGE_PREFIX + key)
    else localStorage.setItem(STORAGE_PREFIX + key, value)
  } catch { /* ignore */ }
}

/**
 * Persist and restore a selected item id for the current route.
 * Returns [selected, setSelected]; setSelected also persists.
 */
export function useSelectionRestore(initial: string | null = null): [string | null, (v: string | null) => void] {
  const location = useLocation()
  const key = location.pathname
  const [selected, setSelectedState] = useState<string | null>(() => readSelection(key) ?? initial)

  useEffect(() => {
    setSelectedState(readSelection(key) ?? initial)
  }, [key, initial])

  const setSelected = useCallback((v: string | null) => {
    setSelectedState(v)
    writeSelection(key, v)
  }, [key])

  return [selected, setSelected]
}
