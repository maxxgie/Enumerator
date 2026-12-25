import React, { useState, useRef } from 'react'

interface HoverStatProps {
  label: string
  value: number | string
  tooltip?: string
  children?: React.ReactNode
}

export function HoverStat({ label, value, tooltip, children }: HoverStatProps) {
  const [show, setShow] = useState(false)
  const ref = useRef<HTMLSpanElement>(null)

  return (
    <span
      ref={ref}
      style={{ position: 'relative', cursor: 'help' }}
      onMouseEnter={() => setShow(true)}
      onMouseLeave={() => setShow(false)}
    >
      {label}: <b>{value}</b>
      {show && tooltip && (
        <span
          style={{
            position: 'absolute',
            bottom: '100%',
            left: '50%',
            transform: 'translateX(-50%)',
            background: 'var(--chrome, #333)',
            color: '#fff',
            padding: '6px 10px',
            borderRadius: 4,
            fontSize: 11,
            whiteSpace: 'nowrap',
            zIndex: 10000,
            boxShadow: '0 2px 8px rgba(0,0,0,0.3)',
            marginBottom: 4,
          }}
        >
          {tooltip}
        </span>
      )}
      {children}
    </span>
  )
}