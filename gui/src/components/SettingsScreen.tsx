import { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'

const SECTIONS = [
  { id: 'general', label: 'General', icon: '⚙️' },
  { id: 'scanning', label: 'Scanning', icon: '🔍' },
  { id: 'network', label: 'Network', icon: '🌐' },
  { id: 'discovery', label: 'Recon / Discovery', icon: '📡' },
  { id: 'crawl', label: 'Crawler', icon: '🕷️' },
  { id: 'javascript', label: 'JavaScript', icon: '📜' },
  { id: 'email', label: 'Email', icon: '✉️' },
  { id: 'webintel', label: 'Web Intelligence', icon: '🧠' },
  { id: 'reporting', label: 'Reporting', icon: '📄' },
  { id: 'advanced', label: 'Advanced', icon: '⚡' }
]

function sectionFor(key: string): string {
  if (key.startsWith('recon_')) return 'discovery'
  if (key.startsWith('crawl_')) return 'crawl'
  if (key.startsWith('js_')) return 'javascript'
  if (key.startsWith('email_')) return 'email'
  if (key.startsWith('web_intel_')) return 'webintel'
  if (key.startsWith('dns_') || key.startsWith('proxy') || key.startsWith('network_') ||
      key.startsWith('udp_') || key === 'proxies' || key === 'egress_guard' || key === 'allow_private') return 'network'
  if (key.startsWith('rate_limit') || key.startsWith('circuit') ||
      ['concurrency', 'per_request_delay', 'http_timeout', 'retry_backoff_base', 'max_retry_after',
       'resume', 'passive_only', 'verify_ssl', 'user_agent', 'wordlist_file', 'speed',
       'checkpoint_every', 'max_retries_per_host', 'require_authorization'].includes(key)) return 'scanning'
  if (key === 'report_dir' || key === 'audit_log' || key.startsWith('verify_')) return 'reporting'
  if (['enable_bulk_persist', 'enable_wal', 'enable_accuracy', 'accuracy_second_pass', 'enable_monitor',
       'enable_notify', 'recursive', 'enable_screenshots', 'enable_tls', 'enable_risk', 'enable_assets'].includes(key)) return 'advanced'
  return 'general'
}

function titleize(key: string): string {
  return key.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

function coerceList(text: string): any {
  const tokens = text.split('\n').map((t) => t.trim()).filter(Boolean)
  if (!tokens.length) return []
  if (tokens.every((t) => /^-?\d+$/.test(t))) return tokens.map(Number)
  return tokens
}

function SettingsScreen({ subtabId }: { subtabId?: string }) {
  const navigate = useNavigate()
  const { getConfig, saveConfig } = useApi()
  const [settings, setSettings] = useState<Record<string, any>>({})
  const [original, setOriginal] = useState<Record<string, any>>({})
  const [hasChanges, setHasChanges] = useState(false)
  const [isLoading, setIsLoading] = useState(true)
  const [isSaving, setIsSaving] = useState(false)
  const [saveStatus, setSaveStatus] = useState<'idle' | 'success' | 'error'>('idle')
  const [saveError, setSaveError] = useState('')
  const [activeSection, setActiveSection] = useState(subtabId || 'general')

  useEffect(() => {
    let cancelled = false
    getConfig()
      .then((r) => {
        if (cancelled) return
        if (r?.status === 'ok' && r.config?.settings) {
          setSettings(r.config.settings)
          setOriginal({ ...r.config.settings })
        }
      })
      .catch((e) => { if (!cancelled) { setSaveStatus('error'); setSaveError(e?.message || 'Failed to load config') } })
      .finally(() => { if (!cancelled) setIsLoading(false) })
    return () => { cancelled = true }
  }, [getConfig])

  useEffect(() => {
    if (subtabId && subtabId !== activeSection) setActiveSection(subtabId)
  }, [subtabId, activeSection])

  const handleChange = useCallback((key: string, value: any) => {
    setSettings((prev) => {
      const next = { ...prev, [key]: value }
      setHasChanges(JSON.stringify(next) !== JSON.stringify(original))
      return next
    })
  }, [original])

  const handleSave = async () => {
    setIsSaving(true)
    setSaveStatus('idle')
    setSaveError('')
    try {
      const res = await saveConfig(settings)
      if (res?.status !== 'ok') throw new Error(res?.error || 'Failed to save')
      setOriginal({ ...settings })
      setHasChanges(false)
      setSaveStatus('success')
      setTimeout(() => setSaveStatus('idle'), 3000)
    } catch (e: any) {
      setSaveStatus('error')
      setSaveError(e?.message || 'Failed to save settings')
      setTimeout(() => setSaveStatus('idle'), 6000)
    } finally {
      setIsSaving(false)
    }
  }

  const handleRevert = () => { setSettings({ ...original }); setHasChanges(false) }

  const handleExportYaml = () => {
    const yaml = Object.entries(settings).map(([k, v]) => {
      if (Array.isArray(v)) return `${k}: [${v.map((x) => typeof x === 'number' ? x : `"${x}"`).join(', ')}]`
      if (v === null) return `${k}: null`
      return `${k}: ${typeof v === 'string' ? `"${v.replace(/"/g, '\\"')}"` : v}`
    }).join('\n')
    const blob = new Blob([yaml], { type: 'application/x-yaml' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'scanner-config.yaml'
    a.click()
    URL.revokeObjectURL(url)
  }

  const renderField = (key: string) => {
    const value = settings[key]
    const set = (v: any) => handleChange(key, v)
    if (typeof value === 'boolean') {
      return (
        <label key={key} className="settings-field checkbox-field">
          <input type="checkbox" checked={value} onChange={(e) => set(e.target.checked)} />
          <span>{titleize(key)}</span>
        </label>
      )
    }
    if (Array.isArray(value)) {
      return (
        <div key={key} className="settings-field">
          <label htmlFor={key}>{titleize(key)}</label>
          <textarea id={key} rows={3} value={value.join('\n')} onChange={(e) => set(coerceList(e.target.value))} />
          <span className="field-help">One value per line</span>
        </div>
      )
    }
    if (typeof value === 'number') {
      return (
        <div key={key} className="settings-field">
          <label htmlFor={key}>{titleize(key)}</label>
          <input type="number" id={key} step={Number.isInteger(value) ? 1 : 'any'} value={value} onChange={(e) => set(e.target.value === '' ? 0 : Number(e.target.value))} />
        </div>
      )
    }
    return (
      <div key={key} className="settings-field">
        <label htmlFor={key}>{titleize(key)}</label>
        <input type="text" id={key} value={value ?? ''} onChange={(e) => set(e.target.value)} />
      </div>
    )
  }

  const sectionConfig = SECTIONS.find((s) => s.id === activeSection)
  const keys = Object.keys(settings).filter((k) => sectionFor(k) === activeSection)

  if (isLoading) {
    return (
      <div className="module-screen">
        <PageHeader title="Settings" description="Configuration for the scanner backend." />
        <div className="loading">Loading settings...</div>
      </div>
    )
  }

  return (
    <div className="module-screen">
      <PageHeader title="Settings" description="Configuration for the scanner backend (saved to config.yaml)." />

      <div className="settings-layout">
        <aside className="settings-sidebar">
          <nav className="settings-nav">
            {SECTIONS.map((section) => (
              <button key={section.id}
                className={`settings-nav-item ${activeSection === section.id ? 'active' : ''}`}
                onClick={() => navigate(`/system/settings/${section.id}`)}>
                <span className="nav-icon">{section.icon}</span>
                <span className="nav-label">{section.label}</span>
              </button>
            ))}
          </nav>
        </aside>

        <main className="settings-main">
          <header className="settings-header">
            <h2>{sectionConfig?.icon} {sectionConfig?.label}</h2>
            <div className="settings-actions">
              <button className="btn btn-secondary" onClick={handleRevert} disabled={!hasChanges || isSaving}>Revert</button>
              <button className="btn btn-secondary" onClick={handleExportYaml}>Export YAML</button>
              <button className="btn btn-primary" onClick={handleSave} disabled={!hasChanges || isSaving}>
                {isSaving ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </header>

          {saveStatus === 'success' && <div className="save-notification success">Settings saved successfully</div>}
          {saveStatus === 'error' && <div className="save-notification error">{saveError || 'Failed to save settings'}</div>}

          <Panel title="Settings" className="settings-panel">
            <div className="settings-grid">
              {keys.length ? keys.map(renderField) : <div className="loading">No fields in this section.</div>}
            </div>
          </Panel>
        </main>
      </div>
    </div>
  )
}

export default SettingsScreen