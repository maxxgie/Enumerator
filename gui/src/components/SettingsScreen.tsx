import React, { useState, useEffect, useCallback } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'

interface SettingsField {
  key: string
  label: string
  type: 'text' | 'number' | 'boolean' | 'select' | 'textarea' | 'password'
  section: string
  defaultValue: any
  options?: Array<{ value: string; label: string }>
  placeholder?: string
  help?: string
  required?: boolean
}

const SETTINGS_FIELDS: SettingsField[] = [
  // General section
  { key: 'app_name', label: 'Application Name', type: 'text', section: 'general', defaultValue: 'Enumerator', placeholder: 'Enumerator' },
  { key: 'app_version', label: 'Version', type: 'text', section: 'general', defaultValue: '1.0.0', placeholder: '1.0.0' },
  { key: 'debug_mode', label: 'Debug Mode', type: 'boolean', section: 'general', defaultValue: false, help: 'Enable verbose logging and debug endpoints' },
  { key: 'log_level', label: 'Log Level', type: 'select', section: 'general', defaultValue: 'info', options: [
    { value: 'debug', label: 'Debug' },
    { value: 'info', label: 'Info' },
    { value: 'warn', label: 'Warning' },
    { value: 'error', label: 'Error' }
  ]},
  { key: 'telemetry_enabled', label: 'Enable Telemetry', type: 'boolean', section: 'general', defaultValue: false, help: 'Send anonymous usage statistics' },
  { key: 'auto_update', label: 'Auto Update', type: 'boolean', section: 'general', defaultValue: true, help: 'Automatically check for updates' },
  { key: 'language', label: 'Language', type: 'select', section: 'general', defaultValue: 'en', options: [
    { value: 'en', label: 'English' },
    { value: 'es', label: 'Spanish' },
    { value: 'fr', label: 'French' },
    { value: 'de', label: 'German' },
    { value: 'ja', label: 'Japanese' }
  ]},
  { key: 'timezone', label: 'Timezone', type: 'select', section: 'general', defaultValue: 'UTC', options: [
    { value: 'UTC', label: 'UTC' },
    { value: 'America/New_York', label: 'Eastern Time' },
    { value: 'America/Chicago', label: 'Central Time' },
    { value: 'America/Denver', label: 'Mountain Time' },
    { value: 'America/Los_Angeles', label: 'Pacific Time' },
    { value: 'Europe/London', label: 'London' },
    { value: 'Europe/Paris', label: 'Paris' },
    { value: 'Asia/Tokyo', label: 'Tokyo' }
  ]},

  // Scanning section
  { key: 'max_concurrent_scans', label: 'Max Concurrent Scans', type: 'number', section: 'scanning', defaultValue: 4, help: 'Maximum number of simultaneous scan jobs' },
  { key: 'scan_timeout', label: 'Scan Timeout (seconds)', type: 'number', section: 'scanning', defaultValue: 3600, help: 'Maximum time before a scan is terminated' },
  { key: 'default_scan_profile', label: 'Default Scan Profile', type: 'select', section: 'scanning', defaultValue: 'standard', options: [
    { value: 'quick', label: 'Quick' },
    { value: 'standard', label: 'Standard' },
    { value: 'deep', label: 'Deep' },
    { value: 'comprehensive', label: 'Comprehensive' }
  ]},
  { key: 'enable_passive_recon', label: 'Enable Passive Recon', type: 'boolean', section: 'scanning', defaultValue: true },
  { key: 'enable_active_recon', label: 'Enable Active Recon', type: 'boolean', section: 'scanning', defaultValue: true },
  { key: 'enable_brute_force', label: 'Enable Brute Force', type: 'boolean', section: 'scanning', defaultValue: false, help: 'Enable DNS/credential brute forcing (use with caution)' },
  { key: 'wordlist_path', label: 'Wordlist Path', type: 'text', section: 'scanning', defaultValue: '/usr/share/wordlists', placeholder: '/usr/share/wordlists' },
  { key: 'rate_limit_requests', label: 'Rate Limit (req/sec)', type: 'number', section: 'scanning', defaultValue: 50, help: 'Maximum requests per second per target' },
  { key: 'respect_robots_txt', label: 'Respect robots.txt', type: 'boolean', section: 'scanning', defaultValue: true },
  { key: 'follow_redirects', label: 'Follow Redirects', type: 'boolean', section: 'scanning', defaultValue: true },
  { key: 'max_redirects', label: 'Max Redirects', type: 'number', section: 'scanning', defaultValue: 10 },
  { key: 'user_agent', label: 'Custom User Agent', type: 'text', section: 'scanning', defaultValue: 'Enumerator/1.0', placeholder: 'Enumerator/1.0' },
  { key: 'scan_ports', label: 'Port Range', type: 'text', section: 'scanning', defaultValue: '1-1000', placeholder: '1-1000' },
  { key: 'enable_service_detection', label: 'Service Detection', type: 'boolean', section: 'scanning', defaultValue: true },
  { key: 'enable_os_detection', label: 'OS Detection', type: 'boolean', section: 'scanning', defaultValue: false, help: 'Requires root privileges' },
  { key: 'scan_delay', label: 'Scan Delay (ms)', type: 'number', section: 'scanning', defaultValue: 0, help: 'Delay between requests' },

  // Network section
  { key: 'proxy_enabled', label: 'Use Proxy', type: 'boolean', section: 'network', defaultValue: false },
  { key: 'proxy_url', label: 'Proxy URL', type: 'text', section: 'network', defaultValue: '', placeholder: 'http://proxy:8080', help: 'HTTP/HTTPS/SOCKS5 proxy' },
  { key: 'proxy_username', label: 'Proxy Username', type: 'text', section: 'network', defaultValue: '' },
  { key: 'proxy_password', label: 'Proxy Password', type: 'password', section: 'network', defaultValue: '' },
  { key: 'dns_servers', label: 'DNS Servers', type: 'textarea', section: 'network', defaultValue: '1.1.1.1\n8.8.8.8', placeholder: 'One per line', help: 'Custom DNS resolvers' },
  { key: 'dns_timeout', label: 'DNS Timeout (seconds)', type: 'number', section: 'network', defaultValue: 5 },
  { key: 'enable_ipv6', label: 'Enable IPv6', type: 'boolean', section: 'network', defaultValue: true },
  { key: 'source_ip', label: 'Source IP', type: 'text', section: 'network', defaultValue: '', placeholder: 'Auto-detect', help: 'Bind to specific interface IP' },
  { key: 'tls_verify', label: 'Verify TLS Certificates', type: 'boolean', section: 'network', defaultValue: true },
  { key: 'ca_bundle_path', label: 'CA Bundle Path', type: 'text', section: 'network', defaultValue: '', placeholder: '/etc/ssl/certs/ca-certificates.crt' },
  { key: 'connection_timeout', label: 'Connection Timeout (seconds)', type: 'number', section: 'network', defaultValue: 10 },
  { key: 'read_timeout', label: 'Read Timeout (seconds)', type: 'number', section: 'network', defaultValue: 30 },
  { key: 'max_connections', label: 'Max Connections', type: 'number', section: 'network', defaultValue: 100, help: 'Total concurrent connections' },
  { key: 'keepalive_enabled', label: 'HTTP Keep-Alive', type: 'boolean', section: 'network', defaultValue: true },
  { key: 'tcp_fastopen', label: 'TCP Fast Open', type: 'boolean', section: 'network', defaultValue: false },

  // Authentication section
  { key: 'default_auth_type', label: 'Default Auth Type', type: 'select', section: 'auth', defaultValue: 'none', options: [
    { value: 'none', label: 'None' },
    { value: 'bearer', label: 'Bearer Token' },
    { value: 'basic', label: 'Basic Auth' },
    { value: 'api_key', label: 'API Key' },
    { value: 'cookie', label: 'Session Cookie' },
    { value: 'oauth2', label: 'OAuth 2.0' }
  ]},
  { key: 'bearer_token', label: 'Bearer Token', type: 'password', section: 'auth', defaultValue: '' },
  { key: 'basic_username', label: 'Basic Auth Username', type: 'text', section: 'auth', defaultValue: '' },
  { key: 'basic_password', label: 'Basic Auth Password', type: 'password', section: 'auth', defaultValue: '' },
  { key: 'api_key_name', label: 'API Key Header Name', type: 'text', section: 'auth', defaultValue: 'X-API-Key', placeholder: 'X-API-Key' },
  { key: 'api_key_value', label: 'API Key Value', type: 'password', section: 'auth', defaultValue: '' },
  { key: 'cookie_name', label: 'Session Cookie Name', type: 'text', section: 'auth', defaultValue: 'sessionid', placeholder: 'sessionid' },
  { key: 'cookie_value', label: 'Session Cookie Value', type: 'password', section: 'auth', defaultValue: '' },
  { key: 'oauth2_client_id', label: 'OAuth2 Client ID', type: 'text', section: 'auth', defaultValue: '' },
  { key: 'oauth2_client_secret', label: 'OAuth2 Client Secret', type: 'password', section: 'auth', defaultValue: '' },
  { key: 'oauth2_token_url', label: 'OAuth2 Token URL', type: 'text', section: 'auth', defaultValue: '', placeholder: 'https://auth.example.com/token' },
  { key: 'oauth2_scopes', label: 'OAuth2 Scopes', type: 'text', section: 'auth', defaultValue: '', placeholder: 'read write' },
  { key: 'auth_retry_on_401', label: 'Retry on 401', type: 'boolean', section: 'auth', defaultValue: true, help: 'Auto-refresh token on unauthorized' },
  { key: 'csrf_protection', label: 'CSRF Protection', type: 'boolean', section: 'auth', defaultValue: true },
  { key: 'jwt_algorithm', label: 'JWT Algorithm', type: 'select', section: 'auth', defaultValue: 'HS256', options: [
    { value: 'HS256', label: 'HS256' },
    { value: 'RS256', label: 'RS256' },
    { value: 'ES256', label: 'ES256' }
  ]},

  // Storage section
  { key: 'database_path', label: 'Database Path', type: 'text', section: 'storage', defaultValue: './data/enumerator.db', placeholder: './data/enumerator.db' },
  { key: 'database_backup_enabled', label: 'Auto Backup', type: 'boolean', section: 'storage', defaultValue: true },
  { key: 'backup_interval_hours', label: 'Backup Interval (hours)', type: 'number', section: 'storage', defaultValue: 24 },
  { key: 'backup_retention_days', label: 'Backup Retention (days)', type: 'number', section: 'storage', defaultValue: 30 },
  { key: 'backup_path', label: 'Backup Directory', type: 'text', section: 'storage', defaultValue: './backups', placeholder: './backups' },
  { key: 'evidence_retention_days', label: 'Evidence Retention (days)', type: 'number', section: 'storage', defaultValue: 90 },
  { key: 'max_database_size_gb', label: 'Max Database Size (GB)', type: 'number', section: 'storage', defaultValue: 10 },
  { key: 'compress_old_data', label: 'Compress Old Data', type: 'boolean', section: 'storage', defaultValue: true, help: 'Compress data older than 30 days' },
  { key: 'export_format', label: 'Default Export Format', type: 'select', section: 'storage', defaultValue: 'json', options: [
    { value: 'json', label: 'JSON' },
    { value: 'csv', label: 'CSV' },
    { value: 'xlsx', label: 'Excel' },
    { value: 'pdf', label: 'PDF' }
  ]},
  { key: 'encryption_enabled', label: 'Encrypt Database', type: 'boolean', section: 'storage', defaultValue: false, help: 'Encrypt SQLite database at rest' },
  { key: 'encryption_key', label: 'Encryption Key', type: 'password', section: 'storage', defaultValue: '' },

  // Integrations section
  { key: 'slack_webhook_url', label: 'Slack Webhook URL', type: 'text', section: 'integrations', defaultValue: '', placeholder: 'https://hooks.slack.com/services/...' },
  { key: 'slack_channel', label: 'Slack Channel', type: 'text', section: 'integrations', defaultValue: '#security', placeholder: '#security' },
  { key: 'slack_notify_findings', label: 'Notify on Findings', type: 'boolean', section: 'integrations', defaultValue: true },
  { key: 'slack_notify_scans', label: 'Notify on Scan Complete', type: 'boolean', section: 'integrations', defaultValue: false },
  { key: 'jira_url', label: 'Jira URL', type: 'text', section: 'integrations', defaultValue: '', placeholder: 'https://company.atlassian.net' },
  { key: 'jira_username', label: 'Jira Username', type: 'text', section: 'integrations', defaultValue: '' },
  { key: 'jira_api_token', label: 'Jira API Token', type: 'password', section: 'integrations', defaultValue: '' },
  { key: 'jira_project_key', label: 'Jira Project Key', type: 'text', section: 'integrations', defaultValue: 'SEC', placeholder: 'SEC' },
  { key: 'jira_issue_type', label: 'Jira Issue Type', type: 'select', section: 'integrations', defaultValue: 'Bug', options: [
    { value: 'Bug', label: 'Bug' },
    { value: 'Task', label: 'Task' },
    { value: 'Story', label: 'Story' },
    { value: 'Vulnerability', label: 'Vulnerability' }
  ]},
  { key: 'github_token', label: 'GitHub Token', type: 'password', section: 'integrations', defaultValue: '' },
  { key: 'github_org', label: 'GitHub Organization', type: 'text', section: 'integrations', defaultValue: '' },
  { key: 'github_repo', label: 'GitHub Repository', type: 'text', section: 'integrations', defaultValue: '' },
  { key: 'github_auto_create_issues', label: 'Auto Create Issues', type: 'boolean', section: 'integrations', defaultValue: false },
  { key: 'webhook_url', label: 'Generic Webhook URL', type: 'text', section: 'integrations', defaultValue: '', placeholder: 'https://webhook.example.com' },
  { key: 'webhook_secret', label: 'Webhook Secret', type: 'password', section: 'integrations', defaultValue: '' },
  { key: 'webhook_events', label: 'Webhook Events', type: 'textarea', section: 'integrations', defaultValue: 'finding.created\nscan.completed\nreport.generated', placeholder: 'One event per line' },

  // Appearance section
  { key: 'theme', label: 'Theme', type: 'select', section: 'appearance', defaultValue: 'dark', options: [
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
    { value: 'system', label: 'System' }
  ]},
  { key: 'accent_color', label: 'Accent Color', type: 'select', section: 'appearance', defaultValue: 'burp', options: [
    { value: 'burp', label: 'Burp Orange (#FF6633)' },
    { value: 'blue', label: 'Blue (#007ACC)' },
    { value: 'green', label: 'Green (#28A745)' },
    { value: 'purple', label: 'Purple (#6F42C1)' },
    { value: 'red', label: 'Red (#DC3545)' }
  ]},
  { key: 'font_size', label: 'Font Size', type: 'select', section: 'appearance', defaultValue: 'medium', options: [
    { value: 'small', label: 'Small (12px)' },
    { value: 'medium', label: 'Medium (14px)' },
    { value: 'large', label: 'Large (16px)' }
  ]},
  { key: 'compact_mode', label: 'Compact Mode', type: 'boolean', section: 'appearance', defaultValue: false, help: 'Reduce padding and spacing' },
  { key: 'show_line_numbers', label: 'Show Line Numbers', type: 'boolean', section: 'appearance', defaultValue: true },
  { key: 'animations_enabled', label: 'Animations', type: 'boolean', section: 'appearance', defaultValue: true },
  { key: 'table_density', label: 'Table Density', type: 'select', section: 'appearance', defaultValue: 'comfortable', options: [
    { value: 'compact', label: 'Compact' },
    { value: 'comfortable', label: 'Comfortable' },
    { value: 'spacious', label: 'Spacious' }
  ]},
  { key: 'sidebar_width', label: 'Sidebar Width (px)', type: 'number', section: 'appearance', defaultValue: 238 },
  { key: 'log_dock_height', label: 'Log Dock Height (px)', type: 'number', section: 'appearance', defaultValue: 158 },

  // Advanced section
  { key: 'enable_experimental', label: 'Experimental Features', type: 'boolean', section: 'advanced', defaultValue: false },
  { key: 'worker_processes', label: 'Worker Processes', type: 'number', section: 'advanced', defaultValue: 4, help: 'Number of worker processes' },
  { key: 'worker_memory_limit_mb', label: 'Worker Memory Limit (MB)', type: 'number', section: 'advanced', defaultValue: 512 },
  { key: 'queue_priority_boost', label: 'Priority Boost', type: 'boolean', section: 'advanced', defaultValue: true, help: 'Boost priority for high-severity tasks' },
  { key: 'dead_letter_retention_days', label: 'Dead Letter Retention (days)', type: 'number', section: 'advanced', defaultValue: 7 },
  { key: 'enable_profiling', label: 'Enable Profiling', type: 'boolean', section: 'advanced', defaultValue: false },
  { key: 'profiling_port', label: 'Profiling Port', type: 'number', section: 'advanced', defaultValue: 6060 },
  { key: 'metrics_enabled', label: 'Prometheus Metrics', type: 'boolean', section: 'advanced', defaultValue: false },
  { key: 'metrics_port', label: 'Metrics Port', type: 'number', section: 'advanced', defaultValue: 9090 },
  { key: 'api_rate_limit', label: 'API Rate Limit (req/min)', type: 'number', section: 'advanced', defaultValue: 1000 },
  { key: 'cors_origins', label: 'CORS Origins', type: 'textarea', section: 'advanced', defaultValue: '*', placeholder: 'One origin per line' },
  { key: 'allowed_hosts', label: 'Allowed Hosts', type: 'textarea', section: 'advanced', defaultValue: '*', placeholder: 'One host per line' },
  { key: 'secret_key', label: 'Secret Key', type: 'password', section: 'advanced', defaultValue: '', help: 'JWT signing key (auto-generated if empty)' },
  { key: 'session_timeout_hours', label: 'Session Timeout (hours)', type: 'number', section: 'advanced', defaultValue: 24 },
  { key: 'max_login_attempts', label: 'Max Login Attempts', type: 'number', section: 'advanced', defaultValue: 5 },
  { key: 'lockout_duration_minutes', label: 'Lockout Duration (minutes)', type: 'number', section: 'advanced', defaultValue: 15 },

  // About section
  { key: 'about_version', label: 'Version', type: 'text', section: 'about', defaultValue: '1.0.0', help: 'Current application version' },
  { key: 'about_build_date', label: 'Build Date', type: 'text', section: 'about', defaultValue: '2024-12-04', help: 'Build timestamp' },
  { key: 'about_commit_hash', label: 'Commit Hash', type: 'text', section: 'about', defaultValue: 'abc123def', help: 'Git commit hash' },
  { key: 'about_license', label: 'License', type: 'text', section: 'about', defaultValue: 'MIT', help: 'Software license' },
  { key: 'about_author', label: 'Author', type: 'text', section: 'about', defaultValue: 'Enumerator Team', help: 'Project authors' },
  { key: 'about_website', label: 'Website', type: 'text', section: 'about', defaultValue: 'https://enumerator.dev', help: 'Project website' },
  { key: 'about_repository', label: 'Repository', type: 'text', section: 'about', defaultValue: 'https://github.com/enumerator/enumerator', help: 'Source repository' },
  { key: 'about_dependencies', label: 'Dependencies', type: 'textarea', section: 'about', defaultValue: 'FastAPI, SQLAlchemy, React, Vite, SQLite, ...', help: 'Key dependencies' }
]

const SECTIONS = [
  { id: 'general', label: 'General', icon: '⚙️' },
  { id: 'scanning', label: 'Scanning', icon: '🔍' },
  { id: 'network', label: 'Network', icon: '🌐' },
  { id: 'auth', label: 'Authentication', icon: '🔐' },
  { id: 'storage', label: 'Storage', icon: '💾' },
  { id: 'integrations', label: 'Integrations', icon: '🔗' },
  { id: 'appearance', label: 'Appearance', icon: '🎨' },
  { id: 'advanced', label: 'Advanced', icon: '⚡' },
  { id: 'about', label: 'About', icon: 'ℹ️' }
]

function SettingsScreen() {
  const navigate = useNavigate()
  const { subtab = 'general' } = useParams<{ subtab?: string }>()
  const { fetchModuleConfig } = useApi()
  const [settings, setSettings] = useState<Record<string, any>>({})
  const [originalSettings, setOriginalSettings] = useState<Record<string, any>>({})
  const [hasChanges, setHasChanges] = useState(false)
  const [isLoading, setIsLoading] = useState(true)
  const [isSaving, setIsSaving] = useState(false)
  const [saveStatus, setSaveStatus] = useState<'idle' | 'success' | 'error'>('idle')
  const [activeSection, setActiveSection] = useState(subtab || 'general')

  // Load settings on mount
  useEffect(() => {
    const loadSettings = async () => {
      try {
        const config = await fetchModuleConfig('settings')
        if (config && config.settings) {
          setSettings(config.settings)
          setOriginalSettings({ ...config.settings })
        } else {
          // Initialize with defaults
          const defaults: Record<string, any> = {}
          SETTINGS_FIELDS.forEach(field => {
            defaults[field.key] = field.defaultValue
          })
          setSettings(defaults)
          setOriginalSettings({ ...defaults })
        }
      } catch (error) {
        console.warn('Failed to load settings, using defaults:', error)
        const defaults: Record<string, any> = {}
        SETTINGS_FIELDS.forEach(field => {
          defaults[field.key] = field.defaultValue
        })
        setSettings(defaults)
        setOriginalSettings({ ...defaults })
      } finally {
        setIsLoading(false)
      }
    }
    loadSettings()
  }, [fetchModuleConfig])

  // Update active section when URL changes
  useEffect(() => {
    if (subtab && subtab !== activeSection) {
      setActiveSection(subtab)
    }
  }, [subtab])

  const handleChange = useCallback((key: string, value: any) => {
    setSettings(prev => {
      const next = { ...prev, [key]: value }
      setHasChanges(JSON.stringify(next) !== JSON.stringify(originalSettings))
      return next
    })
  }, [originalSettings])

  const handleSave = async () => {
    setIsSaving(true)
    setSaveStatus('idle')
    try {
      const response = await fetch('http://127.0.0.1:8090/api/modules/settings/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ settings })
      })
      if (!response.ok) throw new Error('Failed to save')
      setOriginalSettings({ ...settings })
      setHasChanges(false)
      setSaveStatus('success')
      setTimeout(() => setSaveStatus('idle'), 3000)
    } catch (error) {
      console.error('Save failed:', error)
      setSaveStatus('error')
      setTimeout(() => setSaveStatus('idle'), 5000)
    } finally {
      setIsSaving(false)
    }
  }

  const handleRevert = () => {
    setSettings({ ...originalSettings })
    setHasChanges(false)
  }

  const handleExportYaml = () => {
    const yaml = Object.entries(settings)
      .map(([key, value]) => {
        const field = SETTINGS_FIELDS.find(f => f.key === key)
        const comment = field?.help ? ` # ${field.help}` : ''
        if (typeof value === 'boolean') return `${key}: ${value}${comment}`
        if (typeof value === 'number') return `${key}: ${value}${comment}`
        if (Array.isArray(value)) return `${key}: [${value.map(v => `"${v}"`).join(', ')}]${comment}`
        return `${key}: "${String(value).replace(/"/g, '\\"')}"${comment}`
      })
      .join('\n')
    
    const blob = new Blob([yaml], { type: 'application/x-yaml' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'enumerator-settings.yaml'
    a.click()
    URL.revokeObjectURL(url)
  }

  const renderField = (field: SettingsField) => {
    const value = settings[field.key] ?? field.defaultValue

    const handleChangeEvent = (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => {
      let newValue: any = e.target.value
      if (field.type === 'number') newValue = newValue === '' ? 0 : Number(newValue)
      else if (field.type === 'boolean') newValue = (e.target as HTMLInputElement).checked
      handleChange(field.key, newValue)
    }

    switch (field.type) {
      case 'boolean':
        return (
          <label className="settings-field checkbox-field">
            <input type="checkbox" id={field.key} checked={value} onChange={handleChangeEvent} />
            <span>{field.label}</span>
            {field.help && <span className="field-help">{field.help}</span>}
          </label>
        )
      case 'select':
        return (
          <div className="settings-field">
            <label htmlFor={field.key}>{field.label}</label>
            <select id={field.key} value={value} onChange={handleChangeEvent}>
              {field.options?.map(opt => (
                <option key={opt.value} value={opt.value}>{opt.label}</option>
              ))}
            </select>
            {field.help && <span className="field-help">{field.help}</span>}
          </div>
        )
      case 'textarea':
        return (
          <div className="settings-field">
            <label htmlFor={field.key}>{field.label}</label>
            <textarea id={field.key} value={value} onChange={handleChangeEvent} rows={3} placeholder={field.placeholder} />
            {field.help && <span className="field-help">{field.help}</span>}
          </div>
        )
      case 'password':
        return (
          <div className="settings-field">
            <label htmlFor={field.key}>{field.label}</label>
            <input type="password" id={field.key} value={value} onChange={handleChangeEvent} placeholder={field.placeholder} />
            {field.help && <span className="field-help">{field.help}</span>}
          </div>
        )
      default:
        return (
          <div className="settings-field">
            <label htmlFor={field.key}>{field.label}</label>
            <input type="text" id={field.key} value={value} onChange={handleChangeEvent} placeholder={field.placeholder} />
            {field.help && <span className="field-help">{field.help}</span>}
          </div>
        )
    }
  }

  const currentSectionFields = SETTINGS_FIELDS.filter(f => f.section === activeSection)
  const sectionConfig = SECTIONS.find(s => s.id === activeSection)

  if (isLoading) {
    return (
      <div className="module-screen">
      <PageHeader
        title="Settings"
        description="Application settings and preferences."
      />
        <div className="loading">Loading settings...</div>
      </div>
    )
  }

  return (
    <div className="module-screen">
      <PageHeader
        title="Settings"
        description="Application settings and preferences."
      />

      <div className="settings-layout">
        <aside className="settings-sidebar">
          <nav className="settings-nav">
            {SECTIONS.map(section => (
              <button
                key={section.id}
                className={`settings-nav-item ${activeSection === section.id ? 'active' : ''}`}
                onClick={() => navigate(`/settings/${section.id}`)}
              >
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
              <button 
                className="btn btn-secondary" 
                onClick={handleRevert} 
                disabled={!hasChanges || isSaving}
              >
                Revert
              </button>
              <button 
                className="btn btn-secondary" 
                onClick={handleExportYaml}
              >
                Export YAML
              </button>
              <button 
                className="btn btn-primary" 
                onClick={handleSave}
                disabled={!hasChanges || isSaving}
              >
                {isSaving ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </header>

          {saveStatus === 'success' && (
            <div className="save-notification success">Settings saved successfully</div>
          )}
          {saveStatus === 'error' && (
            <div className="save-notification error">Failed to save settings</div>
          )}

          <Panel title="Settings" className="settings-panel">
            <div className="settings-grid">
              {currentSectionFields.map(field => renderField(field))}
            </div>
          </Panel>
        </main>
      </div>
    </div>
  )
}

export default SettingsScreen