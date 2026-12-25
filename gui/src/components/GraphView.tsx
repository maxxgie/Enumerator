import React, { useState, useRef, useCallback } from 'react'

interface GraphNode {
  id?: unknown
  value?: unknown
  label?: unknown
  type?: unknown
  [key: string]: unknown
}

interface GraphEdge {
  source?: unknown
  target?: unknown
  src_id?: unknown
  dst_id?: unknown
  src?: unknown
  dst?: unknown
  target_id?: unknown
  relation?: unknown
  type?: unknown
  [key: string]: unknown
}

interface GraphViewProps {
  nodes: GraphNode[]
  edges: GraphEdge[]
  height?: number
}

export function GraphView({ nodes, edges, height = 300 }: GraphViewProps) {
  const [scale, setScale] = useState(1)
  const [pan, setPan] = useState({ x: 0, y: 0 })
  const [nodePositions, setNodePositions] = useState<Record<string, { x: number; y: number }>>({})
  const [dragging, setDragging] = useState<string | null>(null)
  const [panning, setPanning] = useState(false)
  const [tooltip, setTooltip] = useState<{ x: number; y: number; text: string } | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const dragStart = useRef<{ x: number; y: number; nodeX: number; nodeY: number } | null>(null)
  const panStart = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null)

  const cx = 300, cy = 150, r = 120
  const n = nodes.length

  // Initialize positions
  const positions: Record<string, { x: number; y: number }> = { ...nodePositions }
  nodes.forEach((node, i) => {
    const id = String(node.id || node.value || node.label || i)
    if (!positions[id]) {
      const angle = (2 * Math.PI * i) / Math.max(n, 1)
      positions[id] = { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) }
    }
  })

  const nodeId = (node: GraphNode, i: number) => String(node.id || node.value || node.label || i)
  const edgeSrc = (e: GraphEdge) => String(e.source || e.src_id || e.src || '')
  const edgeTgt = (e: GraphEdge) => String(e.target || e.dst_id || e.dst || e.target_id || '')

  const handleWheel = useCallback((e: React.WheelEvent) => {
    e.preventDefault()
    const delta = e.deltaY > 0 ? 0.9 : 1.1
    setScale((s) => Math.min(4, Math.max(0.3, s * delta)))
  }, [])

  const handleMouseDown = useCallback((e: React.MouseEvent, nodeIdStr?: string) => {
    if (nodeIdStr) {
      const pos = positions[nodeIdStr]
      if (pos) {
        setDragging(nodeIdStr)
        dragStart.current = { x: e.clientX, y: e.clientY, nodeX: pos.x, nodeY: pos.y }
      }
    } else {
      setPanning(true)
      panStart.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y }
    }
  }, [positions, pan])

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    if (dragging && dragStart.current) {
      const dx = (e.clientX - dragStart.current.x) / scale
      const dy = (e.clientY - dragStart.current.y) / scale
      setNodePositions((prev) => ({
        ...prev,
        [dragging]: { x: dragStart.current!.nodeX + dx, y: dragStart.current!.nodeY + dy },
      }))
    } else if (panning && panStart.current) {
      const dx = (e.clientX - panStart.current.x)
      const dy = (e.clientY - panStart.current.y)
      setPan({ x: panStart.current.panX + dx, y: panStart.current.panY + dy })
    }
  }, [dragging, panning, scale])

  const handleMouseUp = useCallback(() => {
    setDragging(null)
    setPanning(false)
    dragStart.current = null
    panStart.current = null
  }, [])

  const resetView = useCallback(() => {
    setScale(1)
    setPan({ x: 0, y: 0 })
    setNodePositions({})
  }, [])

  const nodeLabel = (node: GraphNode) => String(node.label || node.value || node.id || 'node')

  return (
    <div style={{ position: 'relative' }}>
      <div style={{ position: 'absolute', top: 4, right: 4, zIndex: 10, display: 'flex', gap: 4 }}>
        <button onClick={() => setScale((s) => Math.min(4, s * 1.2))} style={{ fontSize: 11, padding: '2px 6px', cursor: 'pointer' }}>+</button>
        <button onClick={() => setScale((s) => Math.max(0.3, s * 0.8))} style={{ fontSize: 11, padding: '2px 6px', cursor: 'pointer' }}>-</button>
        <button onClick={resetView} style={{ fontSize: 11, padding: '2px 6px', cursor: 'pointer' }}>Reset</button>
      </div>
      <svg
        ref={svgRef}
        width="100%"
        height={height}
        viewBox="0 0 600 300"
        style={{ background: 'var(--panel, #f9f9f9)', borderRadius: 4, cursor: panning ? 'grabbing' : 'grab' }}
        onWheel={handleWheel}
        onMouseDown={(e) => handleMouseDown(e)}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
      >
        <g transform={`translate(${pan.x},${pan.y}) scale(${scale})`}>
          {edges.map((e, i) => {
            const src = edgeSrc(e)
            const tgt = edgeTgt(e)
            const p1 = positions[src], p2 = positions[tgt]
            if (!p1 || !p2) return null
            const rel = String(e.relation || e.type || 'edge')
            return (
              <line
                key={`e-${i}`}
                x1={p1.x} y1={p1.y} x2={p2.x} y2={p2.y}
                stroke="#999" strokeWidth={1 / scale}
                onMouseEnter={(ev) => setTooltip({ x: ev.clientX, y: ev.clientY, text: `${src} → ${tgt} (${rel})` })}
                onMouseLeave={() => setTooltip(null)}
              />
            )
          })}
          {nodes.map((node, i) => {
            const id = nodeId(node, i)
            const p = positions[id]
            if (!p) return null
            const label = nodeLabel(node)
            return (
              <g
                key={`n-${i}`}
                transform={`translate(${p.x},${p.y})`}
                onMouseDown={(e) => { e.stopPropagation(); handleMouseDown(e, id) }}
                onMouseEnter={(ev) => setTooltip({ x: ev.clientX, y: ev.clientY, text: label })}
                onMouseLeave={() => setTooltip(null)}
                style={{ cursor: 'move' }}
              >
                <circle r={6 / scale} fill="var(--accent, #0066cc)" />
                <text y={-10 / scale} textAnchor="middle" fontSize={9 / scale} fill="var(--text, #333)">
                  {label.slice(0, 12)}
                </text>
              </g>
            )
          })}
        </g>
      </svg>
      {tooltip && (
        <div style={{
          position: 'fixed', left: tooltip.x + 10, top: tooltip.y + 10,
          background: 'rgba(0,0,0,0.8)', color: '#fff', padding: '4px 8px',
          borderRadius: 4, fontSize: 12, pointerEvents: 'none', zIndex: 1000,
          maxWidth: 300, wordBreak: 'break-word',
        }}>
          {tooltip.text}
        </div>
      )}
    </div>
  )
}
