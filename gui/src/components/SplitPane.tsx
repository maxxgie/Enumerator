import { useCallback, useEffect, useRef, useState } from 'react'

export interface SplitPaneProps {
  /** 'horizontal' splits left/right, 'vertical' splits top/bottom. */
  direction: 'horizontal' | 'vertical'
  /** localStorage key used to persist the pane sizes (percentages). */
  storageKey: string
  /** Initial sizes in percent; defaults to equal split. */
  defaultSizes?: number[]
  /** Minimum size of any pane in pixels. */
  minSize?: number
  /** Optional class name for the container. */
  className?: string
  children: React.ReactNode[]
}

function readStored(key: string): number[] | null {
  try {
    const raw = localStorage.getItem(key)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed) && parsed.every((n) => typeof n === 'number')) {
      return parsed as number[]
    }
    return null
  } catch {
    return null
  }
}

function writeStored(key: string, sizes: number[]) {
  try {
    localStorage.setItem(key, JSON.stringify(sizes))
  } catch {
    /* ignore quota / privacy errors */
  }
}

/**
 * A resizable split pane. Panes are sized by percentage; dragging the
 * handle between two panes redistributes their sizes. Sizes persist to
 * localStorage under `storageKey`.
 */
export function SplitPane({
  direction,
  storageKey,
  defaultSizes,
  minSize = 60,
  className,
  children,
}: SplitPaneProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const childrenArray = Array.isArray(children) ? children : [children]
  const count = childrenArray.length

  const initial = readStored(storageKey) ?? defaultSizes ?? Array(count).fill(100 / count)
  const [sizes, setSizes] = useState<number[]>(initial)

  // Keep sizes in sync if the number of children changes.
  useEffect(() => {
    if (sizes.length !== count) {
      const next = Array(count).fill(100 / count)
      setSizes(next)
    }
  }, [count, sizes.length])

  const handleDrag = useCallback(
    (handleIndex: number, e: React.MouseEvent) => {
      e.preventDefault()
      const container = containerRef.current
      if (!container) return
      const rect = container.getBoundingClientRect()
      const total = direction === 'horizontal' ? rect.width : rect.height
      const minPct = (minSize / total) * 100

      const onMouseMove = (ev: MouseEvent) => {
        const pos = direction === 'horizontal' ? ev.clientX - rect.left : ev.clientY - rect.top
        const pct = (pos / total) * 100
        setSizes((prev) => {
          const next = [...prev]
          const leftIdx = handleIndex
          const rightIdx = handleIndex + 1
          const combined = prev[leftIdx] + prev[rightIdx]
          const before = sumBefore(prev, leftIdx)
          const newLeft = Math.min(Math.max(pct - before, minPct), combined - minPct)
          next[leftIdx] = newLeft
          next[rightIdx] = combined - newLeft
          return next
        })
      }
      const onMouseUp = () => {
        document.removeEventListener('mousemove', onMouseMove)
        document.removeEventListener('mouseup', onMouseUp)
        document.body.style.cursor = ''
        document.body.style.userSelect = ''
      }
      document.body.style.cursor = direction === 'horizontal' ? 'col-resize' : 'row-resize'
      document.body.style.userSelect = 'none'
      document.addEventListener('mousemove', onMouseMove)
      document.addEventListener('mouseup', onMouseUp)
    },
    [direction, minSize]
  )

  // Persist on change.
  useEffect(() => {
    writeStored(storageKey, sizes)
  }, [storageKey, sizes])

  const isHorizontal = direction === 'horizontal'

  return (
    <div
      ref={containerRef}
      className={className}
      style={{
        display: 'flex',
        flexDirection: isHorizontal ? 'row' : 'column',
        width: '100%',
        height: '100%',
        overflow: 'hidden',
      }}
    >
      {childrenArray.map((child, i) => (
        <div
          key={i}
          style={{
            [isHorizontal ? 'width' : 'height']: `${sizes[i] ?? 100 / count}%`,
            overflow: 'auto',
            flexShrink: 0,
          } as React.CSSProperties}
        >
          {child}
        </div>
      )).reduce<React.ReactNode[]>((acc, el, i) => {
        acc.push(el)
        if (i < count - 1) {
          acc.push(
            <div
              key={`handle-${i}`}
              onMouseDown={(e) => handleDrag(i, e)}
              style={{
                [isHorizontal ? 'width' : 'height']: '6px',
                cursor: isHorizontal ? 'col-resize' : 'row-resize',
                background: 'var(--border, #444)',
                flexShrink: 0,
                zIndex: 5,
              }}
            />
          )
        }
        return acc
      }, [])}
    </div>
  )
}

function sumBefore(arr: number[], idx: number): number {
  let s = 0
  for (let i = 0; i < idx; i++) s += arr[i]
  return s
}
