import { useState, useEffect } from 'react'

interface Preset {
  name: string
  layout: unknown
  tabs: unknown
  createdAt: number
}

const STORAGE_KEY = 'enumerator.workspacePresets.v1'

function loadPresets(): Preset[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed)) return parsed
    }
  } catch { /* ignore */ }
  return []
}

function savePresets(presets: Preset[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(presets)) } catch { /* ignore */ }
}

interface Props {
  open: boolean
  onClose: () => void
}

export function WorkspacePresetsDialog({ open, onClose }: Props) {
  const [presets, setPresets] = useState<Preset[]>(() => loadPresets())
  const [name, setName] = useState('')

  useEffect(() => {
    if (open) setPresets(loadPresets())
  }, [open])

  if (!open) return null

  const handleSave = () => {
    const trimmed = name.trim()
    if (!trimmed) return
    const layout = localStorage.getItem('dock.layout.v1')
    const tabs = localStorage.getItem('enumerator.workspaceTabs.v1')
    const newPreset: Preset = {
      name: trimmed,
      layout: layout ? JSON.parse(layout) : null,
      tabs: tabs ? JSON.parse(tabs) : null,
      createdAt: Date.now(),
    }
    const next = [...presets.filter((p) => p.name !== trimmed), newPreset]
    setPresets(next)
    savePresets(next)
    setName('')
  }

  const handleLoad = (preset: Preset) => {
    if (preset.layout) {
      localStorage.setItem('dock.layout.v1', JSON.stringify(preset.layout))
      window.dispatchEvent(new CustomEvent('apply-dock-layout', { detail: preset.layout }))
    }
    if (preset.tabs) {
      localStorage.setItem('enumerator.workspaceTabs.v1', JSON.stringify(preset.tabs))
      window.dispatchEvent(new CustomEvent('apply-workspace-tabs', { detail: preset.tabs }))
    }
    onClose()
  }

  const handleDelete = (presetName: string) => {
    const next = presets.filter((p) => p.name !== presetName)
    setPresets(next)
    savePresets(next)
  }

  return (
    <div className="backdrop" onClick={onClose} style={{ zIndex: 1002 }}>
      <div className="dialog" style={{ maxWidth: '480px' }} onClick={(e) => e.stopPropagation()}>
        <div className="dialog-h">
          <span>Workspace Presets</span>
          <span className="x" onClick={onClose}>×</span>
        </div>
        <div className="dialog-b" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Preset name..."
              style={{ flex: 1, padding: '6px 10px', fontSize: 13 }}
              onKeyDown={(e) => { if (e.key === 'Enter') handleSave() }}
            />
            <button type="button" onClick={handleSave} style={{ padding: '6px 12px', fontSize: 13 }}>Save Current</button>
          </div>
          <div style={{ maxHeight: '300px', overflow: 'auto' }}>
            {presets.length === 0 && (
              <div style={{ padding: 16, textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
                No presets saved yet.
              </div>
            )}
            {presets.map((p) => (
              <div
                key={p.name}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '8px 10px',
                  borderBottom: '1px solid var(--line-soft)',
                  fontSize: 13,
                }}
              >
                <span>{p.name}</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button type="button" onClick={() => handleLoad(p)} style={{ fontSize: 12, padding: '2px 8px' }}>Load</button>
                  <button type="button" onClick={() => handleDelete(p.name)} style={{ fontSize: 12, padding: '2px 8px', color: 'var(--err, #f85149)' }}>Delete</button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
