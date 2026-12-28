import { useState, useEffect, useCallback, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'

/* ------------------------------------------------------------------ schema
   Every Settings model field (scanner/core/config.py) appears exactly once.
   Grouped by relationship/function so related controls sit together.
   A backend guard test fails CI if a new Settings field is added without a
   matching entry here. Keys containing a dot (notify.*) address the nested
   notification-webhook dict. */

type FieldType = 'toggle' | 'number' | 'text' | 'password' | 'select' | 'list' | 'json'

interface FieldDef {
  key: string
  label: string
  help?: string
  type?: FieldType
  options?: { value: string; label: string }[]
  unit?: string
  wide?: boolean
  nullable?: boolean
  placeholder?: string
}

interface GroupDef {
  title: string
  description?: string
  fields: FieldDef[]
}

interface SectionDef {
  id: string
  label: string
  icon: string
  blurb: string
  groups: GroupDef[]
}

const num = (key: string, label: string, extra: Partial<FieldDef> = {}): FieldDef =>
  ({ key, label, type: 'number', ...extra })
const tog = (key: string, label: string, help?: string): FieldDef =>
  ({ key, label, type: 'toggle', help })
const txt = (key: string, label: string, extra: Partial<FieldDef> = {}): FieldDef =>
  ({ key, label, type: 'text', ...extra })
const lst = (key: string, label: string, help?: string): FieldDef =>
  ({ key, label, type: 'list', help: help ?? 'One value per line', wide: true })
const sec = (key: string, label: string, help?: string): FieldDef =>
  ({ key, label, type: 'password', help, wide: true })

const SECTIONS: SectionDef[] = [
  {
    id: 'general', label: 'Scan Engine', icon: '⚙️',
    blurb: 'Core execution behaviour of every scan: pace, resume, HTTP/DNS transport and authorization guardrails.',
    groups: [
      {
        title: 'Execution', description: 'How scans run and recover.',
        fields: [
          { key: 'speed', label: 'Speed profile', type: 'select', help: 'Preset bundle of concurrency, delays and depth.',
            options: [{ value: 'fast', label: 'Fast' }, { value: 'normal', label: 'Normal' }, { value: 'deep', label: 'Deep' }] },
          num('concurrency', 'Concurrency', { help: 'Hosts probed in parallel (1–10000).' }),
          num('concurrency_limit', 'Concurrency limit', { help: 'Max concurrent operations (1–1000).' }),
          { key: 'per_engine_limits', label: 'Per-engine concurrency limits', type: 'json', wide: true, help: 'JSON object mapping engine id to concurrency limit.' },
          tog('passive_only', 'Passive only', 'Public sources only — no direct probing of targets.'),
          tog('resume', 'Resume', 'Resume interrupted scans from checkpoints.'),
          num('checkpoint_every', 'Checkpoint every', { unit: 'hosts', help: 'Persist scan state after this many hosts.' }),
          num('host_limit', 'Host limit', { unit: 'hosts', nullable: true, placeholder: 'Unlimited', help: 'Cap discovered hosts per scan. Empty = unlimited.' }),
          txt('wordlist_file', 'Wordlist file', { placeholder: 'Path to a custom subdomain wordlist' }),
          tog('per_scan_dirs', 'Per-scan report directories', 'Write each scan into its own timestamped folder.'),
          num('progress_step', 'Progress step', { help: 'Progress increment reported to the UI/audit log.' }),
        ],
      },
      {
        title: 'Execution kernel (AEK)', description: 'Unified durable execution plane: compiled DAGs with leases, retries and bounded parallelism. Scope/authorization stay fail-closed.',
        fields: [
          tog('execution_kernel', 'Execution kernel enabled', 'Off = legacy sequential engine (one-release rollback).'),
          num('execution_max_parallel_network', 'Max parallel (network)', { help: 'Concurrent network-class nodes.' }),
          num('execution_max_parallel_browser', 'Max parallel (browser)', { help: 'Concurrent browser-class nodes (memory-bound).' }),
          num('execution_max_parallel_cpu', 'Max parallel (CPU)', { help: 'Concurrent CPU-class nodes.' }),
          num('execution_lease_seconds', 'Node lease timeout', { unit: 'seconds', help: 'Heartbeat window before a running node lease is reclaimed.' }),
          { key: 'reasoning_mode', label: 'Reasoning mode', type: 'select',
            help: 'Observe = record proposals only. Approve = human-approved execution. Auto = budget-gated execution.',
            options: [{ value: 'observe', label: 'Observe' }, { value: 'approve', label: 'Approve' }, { value: 'auto', label: 'Auto' }] },
          num('reasoning_min_confidence', 'Min proposal confidence', { help: '0.0–1.0; proposals below this are recorded, never executed.' }),
          num('reasoning_daily_active_probe_budget', 'Daily active-probe budget', { help: 'Per-program cap on reasoning-triggered active probes. 0 = observe-only.' }),
          num('reasoning_max_cycle_nodes', 'Max reasoning cycle nodes', { help: 'Node budget per reasoning cycle.' }),
          tog('canonical_graph_sync', 'Canonical graph sync on execution completion', 'Projects legacy asset/evidence/finding stores into the canonical graph (schema v41) after each AEK execution. Off = manual `graph sync` only.'),
        ],
      },
      {
        title: 'HTTP & DNS transport',
        fields: [
          txt('user_agent', 'User-Agent', { wide: true, help: 'Sent on every HTTP request the scanner makes.' }),
          tog('verify_ssl', 'Verify TLS certificates', 'Reject invalid/expired certificates on HTTPS probes.'),
          num('http_timeout', 'HTTP timeout', { unit: 'seconds' }),
          num('dns_timeout', 'DNS timeout', { unit: 'seconds' }),
          num('dns_retries', 'DNS retries', { help: 'Extra attempts per DNS query before giving up.' }),
        ],
      },
      {
        title: 'Authorization & safety',
        fields: [
          tog('require_authorization', 'Require authorization', 'Refuse scans of targets without an explicit authorization record.'),
          tog('auto_claim', 'Auto-claim discovered assets', 'Automatically claim newly discovered in-scope assets.'),
        ],
      },
    ],
  },
  {
    id: 'limits', label: 'Rate Limiting & Retries', icon: '🚦',
    blurb: 'How hard the scanner pushes: request pacing, retry backoff and the circuit breaker that backs off failing hosts.',
    groups: [
      {
        title: 'Request pacing',
        fields: [
          num('per_request_delay', 'Delay per request', { unit: 'seconds', help: 'Fixed pause between outbound requests.' }),
          num('rate_limit_global', 'Global rate limit', { unit: 'req/s', help: 'Whole-scanner request ceiling. 0 = unlimited.' }),
          num('rate_limit_per_host', 'Per-host rate limit', { unit: 'req/s', help: 'Ceiling per target host. 0 = unlimited.' }),
        ],
      },
      {
        title: 'Retries & circuit breaker',
        fields: [
          num('max_retries_per_host', 'Max retries per host', { help: 'Retry budget for transient failures on one host.' }),
          num('retry_backoff_base', 'Retry backoff base', { unit: 'seconds', help: 'Exponential backoff starts here and doubles per attempt.' }),
          num('max_retry_after', 'Max Retry-After wait', { unit: 'seconds', help: 'Largest server-provided Retry-After the scanner will honour.' }),
          num('circuit_threshold', 'Circuit breaker threshold', { help: 'Consecutive failures before a host is circuit-broken.' }),
          num('circuit_cooldown', 'Circuit breaker cooldown', { unit: 'seconds', help: 'How long a broken host stays skipped.' }),
        ],
      },
      {
        title: 'Automation schedule retries',
        fields: [
          num('auto_schedule_max_retries', 'Auto-schedule max retries', { help: 'Retries for failed scheduled runs (0–10).' }),
          num('auto_schedule_retry_backoff_seconds', 'Auto-schedule retry backoff', { unit: 'seconds' }),
          tog('auto_schedule_notify_on_failure', 'Notify on schedule failure', 'Send notification when a scheduled run fails.'),
        ],
      },
    ],
  },
  {
    id: 'network', label: 'Network & Egress', icon: '🌐',
    blurb: 'Outbound routing (proxy/egress) and the TCP/UDP port-discovery sweep used by Recon.',
    groups: [
      {
        title: 'Egress routing',
        fields: [
          txt('proxy', 'Proxy URL', { wide: true, placeholder: 'http://127.0.0.1:8080', help: 'Single HTTP/SOCKS proxy for outbound traffic. Empty = direct.' }),
          lst('proxies', 'Proxy pool', 'Rotate through these proxies, one URL per line (used when Proxy URL is empty).'),
          tog('egress_guard', 'Egress guard', 'Block connections to private/link-local addresses unless a target is explicitly in scope.'),
          tog('allow_private', 'Allow private targets', 'Permit scanning of RFC1918/loopback targets (lab use).'),
        ],
      },
      {
        title: 'Port discovery',
        fields: [
          tog('network_enabled', 'Port discovery enabled', 'Run the TCP/UDP service-identification sweep during scans.'),
          num('network_timeout', 'Per-port timeout', { unit: 'seconds' }),
          num('network_max_hosts', 'Max hosts per scan', { help: 'Cap on hosts included in one port sweep.' }),
          num('network_max_ports', 'Max ports per host', { help: 'Cap on ports probed per host.' }),
          lst('network_ports', 'TCP ports', 'Port numbers probed per host, one per line.'),
          tog('udp_enabled', 'UDP probes enabled', 'Also probe UDP services (DNS, NTP, SNMP, …).'),
          lst('network_udp_ports', 'UDP ports', 'UDP port numbers probed per host, one per line.'),
        ],
      },
    ],
  },
  {
    id: 'discovery', label: 'Recon & Discovery', icon: '📡',
    blurb: 'Asset discovery: recon mode, passive-DNS and certificate-transparency sources, and the permutation engine.',
    groups: [
      {
        title: 'Recon',
        fields: [
          { key: 'recon_mode', label: 'Recon mode', type: 'select',
            help: 'Passive = public sources only. Active/full add direct probing (authorization enforced).',
            options: [{ value: 'passive', label: 'Passive' }, { value: 'active', label: 'Active' }, { value: 'full', label: 'Full' }] },
          tog('recon_enrich', 'Enrich results', 'Resolve and annotate discovered assets after collection.'),
          tog('recon_port_scan', 'Port scan during recon', 'Include a quick port sweep in recon runs.'),
          num('recon_rate', 'Recon rate', { unit: 'req/s', help: 'Pace for recon source queries. 0 = unlimited.' }),
          num('recon_top_ports', 'Top ports', { unit: 'ports', help: 'How many common ports the recon sweep checks (1–65535).' }),
        ],
      },
      {
        title: 'Sources',
        description: 'Enable/disable individual data sources by name (see API Keys for provider credentials).',
        fields: [
          lst('recon_enabled_sources', 'Recon sources (allow-list)'),
          lst('recon_disabled_sources', 'Recon sources (deny-list)'),
          lst('passive_dns_enabled_sources', 'Passive DNS sources (allow-list)'),
          lst('passive_dns_disabled_sources', 'Passive DNS sources (deny-list)'),
        ],
      },
      {
        title: 'Passive DNS tuning',
        fields: [
          num('passive_dns_rate_limit', 'Rate limit', { unit: 'req/s' }),
          num('passive_dns_timeout', 'Timeout', { unit: 'seconds' }),
          num('passive_dns_max_results', 'Max results', { unit: 'records', help: 'Hard cap on records kept per query.' }),
        ],
      },
      {
        title: 'Certificate transparency',
        fields: [
          lst('ssl_enabled_sources', 'CT sources (allow-list)'),
          lst('ssl_disabled_sources', 'CT sources (deny-list)'),
          lst('ssl_ct_logs', 'Custom CT logs', 'Extra CT log endpoints (PEM/URL per line), blank = built-in log list.'),
          num('ssl_timeout', 'Timeout', { unit: 'seconds' }),
          num('ssl_max_certificates', 'Max certificates', { help: 'Cap on certificates processed per domain.' }),
          num('ssl_rate_limit', 'Rate limit', { unit: 'req/s' }),
          tog('ssl_verify_merkle', 'Verify Merkle proofs', 'Check signed tree heads where logs provide them.'),
          tog('ssl_include_expired', 'Include expired certificates'),
          tog('ssl_include_precursors', 'Include precertificates'),
        ],
      },
      {
        title: 'Permutation engine',
        fields: [
          tog('enable_permutations', 'Permutation discovery', 'Generate likely subdomains (altdns/dnsgen) and resolve them.'),
          lst('permutation_tech', 'Permutation tools', 'Tool names understood by the engine, one per line.'),
          txt('permutation_wordlist', 'Permutation wordlist', { placeholder: 'Path to a custom wordlist (overrides built-in)' }),
          num('permutation_max_perms', 'Max permutations', { help: 'Upper bound on generated candidates per root.' }),
        ],
      },
      {
        title: 'Deep DNS',
        fields: [
          tog('enable_dns_deep', 'Deep DNS (AXFR/NSEC)', 'Attempt zone transfers and NSEC walking (best-effort, often refused).'),
          tog('enable_san_promotion', 'Promote SAN hosts', 'Feed certificate SAN names back into discovery as candidate hosts.'),
        ],
      },
    ],
  },
  {
    id: 'crawl', label: 'Crawling & JavaScript', icon: '🕷️',
    blurb: 'The site crawler (pages, depth, robots, JS rendering) and static JavaScript analysis limits.',
    groups: [
      {
        title: 'Crawler',
        fields: [
          tog('crawl_enabled', 'Crawler enabled'),
          num('crawl_max_pages', 'Max pages', { unit: 'pages', help: 'Per-host page budget.' }),
          num('crawl_max_depth', 'Max depth', { help: 'Link-follow depth from the seed page.' }),
          num('crawl_max_hosts', 'Max hosts', { help: 'Distinct hosts included in one crawl.' }),
          num('crawl_concurrency', 'Concurrency', { help: 'Pages fetched in parallel.' }),
          num('crawl_timeout', 'Timeout', { unit: 'seconds' }),
          tog('crawl_respect_robots', 'Respect robots.txt'),
          tog('crawl_render_js', 'Render JavaScript', 'Use headless Chromium so JS-rendered links are discovered (slower).'),
          txt('crawl_queue', 'Queue name', { help: 'Task-queue lane crawler jobs are submitted to.' }),
          num('crawl_retention_days', 'Retention', { unit: 'days', nullable: true, placeholder: 'Keep forever', help: 'Days to keep crawled artifacts. Empty = keep forever.' }),
          num('crawl_max_pending', 'Max pending URLs', { help: 'Frontier size cap before the crawler stops enqueueing.' }),
        ],
      },
      {
        title: 'JavaScript analysis',
        fields: [
          num('js_max_file_bytes', 'Max file size', { unit: 'bytes', help: 'Largest JS bundle downloaded for analysis.' }),
          tog('js_follow_source_maps', 'Follow source maps', 'Fetch and apply .map files when present.'),
          tog('js_encrypted_blob', 'Decrypt encrypted blobs', 'Attempt known blob de-obfuscation for packed bundles.'),
        ],
      },
    ],
  },
  {
    id: 'email', label: 'Email Intelligence', icon: '✉️',
    blurb: 'Email infrastructure discovery for in-scope domains: MX/SPF/DKIM/DMARC posture and mailbox enumeration aids.',
    groups: [
      {
        title: 'Email intelligence',
        fields: [
          tog('email_enabled', 'Email intelligence enabled'),
          num('email_timeout', 'Timeout', { unit: 'seconds' }),
          num('email_dns_timeout', 'DNS timeout', { unit: 'seconds' }),
          lst('email_dkim_selectors', 'DKIM selectors', 'Selector names probed for DKIM records, one per line.'),
          tog('email_collect_subdomains', 'Collect subdomains', 'Also enumerate mail hosts on subdomains (slower).'),
          num('email_max_domains', 'Max domains', { help: 'Domains analysed per run.' }),
          num('email_concurrency', 'Concurrency', { help: 'Domains checked in parallel.' }),
        ],
      },
    ],
  },
  {
    id: 'webintel', label: 'Web Intelligence', icon: '🧠',
    blurb: 'Passive web-content intelligence: sitemaps, robots locations and favicon identification.',
    groups: [
      {
        title: 'Web intelligence',
        fields: [
          tog('web_intel_enabled', 'Web intelligence enabled'),
          num('web_intel_timeout', 'Timeout', { unit: 'seconds' }),
          num('web_intel_max_sitemap_urls', 'Max sitemap URLs', { help: 'URLs harvested from a single sitemap.' }),
          tog('web_intel_fetch_favicon', 'Fetch favicons', 'Download favicons for fingerprint matching.'),
        ],
      },
    ],
  },
  {
    id: 'verification', label: 'Verification & Accuracy', icon: '✅',
    blurb: 'Takeover confirmation passes and the accuracy second-pass, plus ancillary enrichment toggles.',
    groups: [
      {
        title: 'Takeover validation',
        fields: [
          tog('enable_validation', 'Validation enabled', 'Run the proof pass that confirms takeover candidates.'),
          num('validation_repeats', 'Validation repeats', { help: 'Repeat each proof this many times to rule out flukes.' }),
          lst('verify_paths', 'Verification paths', 'Paths fetched when confirming a candidate, one per line.'),
          tog('verify_http_fallback', 'HTTP fallback', 'Retry over plain HTTP when HTTPS verification fails.'),
          num('verify_max_body', 'Max body size', { unit: 'bytes', help: 'Largest response body read during verification.' }),
        ],
      },
      {
        title: 'Accuracy & enrichment',
        fields: [
          tog('enable_accuracy', 'Accuracy scoring', 'Score detections and suppress likely false positives.'),
          tog('accuracy_second_pass', 'Accuracy second pass', 'Re-check borderline matches with stricter oracles.'),
          tog('enable_tls', 'TLS fingerprinting', 'Collect certificate/TLS metadata for probed hosts.'),
          tog('enable_risk', 'Risk scoring', 'Attach risk scores to assets and findings.'),
          tog('enable_assets', 'Asset inventory', 'Maintain the asset inventory from scan results.'),
          tog('enable_screenshots', 'Screenshots', 'Capture browser screenshots of probed hosts (slow, needs Chromium).'),
          tog('recursive', 'Recursive scanning', 'Follow redirects/chains beyond the first hop (deep profiles).'),
        ],
      },
    ],
  },
  {
    id: 'cloud', label: 'Cloud Providers', icon: '☁️',
    blurb: 'Cloud asset enumeration (AWS/GCP/Azure storage and hostnames). Provider credentials live in API Keys & Providers.',
    groups: [
      {
        title: 'Provider selection',
        fields: [
          lst('cloud_enabled_providers', 'Enabled providers (allow-list)', 'Provider names, one per line; blank = all enabled.'),
          lst('cloud_disabled_providers', 'Disabled providers (deny-list)', 'Provider names, one per line.'),
        ],
      },
      {
        title: 'Identifiers',
        fields: [
          txt('aws_region', 'AWS region', { placeholder: 'us-east-1' }),
          txt('gcp_project', 'GCP project', { placeholder: 'my-project-id' }),
        ],
      },
      {
        title: 'Enumeration tuning',
        fields: [
          num('cloud_timeout', 'Timeout', { unit: 'seconds' }),
          num('cloud_rate_limit', 'Rate limit', { unit: 'req/s' }),
          num('cloud_max_buckets', 'Max buckets', { help: 'Cap on storage buckets probed per provider.' }),
          tog('cloud_check_permissions', 'Check bucket permissions', 'Probe whether buckets are publicly listable/readable.'),
          txt('cloud_wordlist', 'Cloud wordlist', { placeholder: 'Path to a bucket-name wordlist' }),
        ],
      },
    ],
  },
  {
    id: 'apikeys', label: 'API Keys & Providers', icon: '🔑',
    blurb: 'Third-party credentials the intelligence providers need for full coverage. Secrets are stored server-side in config.yaml and are never sent back to the browser — leave a field blank to keep the stored value, or clear it explicitly.',
    groups: [
      {
        title: 'Passive DNS providers',
        description: 'Keys for the passive-DNS collectors. Providers without a key are skipped silently.',
        fields: [
          sec('securitytrails_key', 'SecurityTrails API key'),
          sec('censys_id', 'Censys API ID'),
          sec('censys_secret', 'Censys API secret'),
          sec('farsight_key', 'Farsight DNSDB key'),
          sec('dnsdb_key', 'DNSDB API key'),
          sec('virustotal_key', 'VirusTotal API key'),
          sec('passivetotal_key', 'PassiveTotal API key'),
          sec('passivetotal_user', 'PassiveTotal username'),
        ],
      },
      {
        title: 'URL intelligence',
        fields: [
          sec('urlscan_api_key', 'urlscan.io API key', 'Enables urlscan submission/search in passive URL sources.'),
        ],
      },
      {
        title: 'AI assistant',
        description: 'Optional OpenAI-compatible summarisation used by triage. Falls back to built-in heuristics without a key.',
        fields: [
          tog('ai_enabled', 'AI assistant enabled', 'Master switch — heuristic fallback always remains available.'),
          sec('ai_api_key', 'AI API key', 'Defaults to the OPENAI_API_KEY environment variable when unset.'),
          txt('ai_model', 'AI model', { placeholder: 'gpt-4o-mini' }),
          txt('ai_endpoint', 'AI endpoint', { wide: true, placeholder: 'https://api.openai.com/v1/chat/completions (default)' }),
        ],
      },
      {
        title: 'Cloud credentials',
        description: 'Leave blank to keep stored values. GCP credentials accept a service-account key file path.',
        fields: [
          sec('aws_access_key', 'AWS access key ID'),
          sec('aws_secret_key', 'AWS secret access key'),
          sec('gcp_credentials', 'GCP credentials'),
          sec('azure_subscription_id', 'Azure subscription ID'),
          sec('azure_tenant_id', 'Azure tenant ID'),
          sec('azure_client_id', 'Azure client ID'),
          sec('azure_client_secret', 'Azure client secret'),
        ],
      },
      {
        title: 'Notification webhooks',
        description: 'Chat/webhook endpoints notified on confirmed vulnerabilities (requires “Notify on findings” in Storage & Platform).',
        fields: [
          sec('notify.slack_webhook', 'Slack webhook URL'),
          sec('notify.discord_webhook', 'Discord webhook URL'),
          sec('notify.webhook_url', 'Generic webhook URL'),
        ],
      },
    ],
  },
  {
    id: 'storage', label: 'Storage & Platform', icon: '💾',
    blurb: 'Where reports and audit logs are written, retention, persistence behaviour and platform guardrails.',
    groups: [
      {
        title: 'Paths & retention',
        fields: [
          txt('report_dir', 'Report directory', { wide: true }),
          txt('audit_log', 'Audit log file', { wide: true }),
          num('retention_days', 'Retention', { unit: 'days', nullable: true, placeholder: 'Keep forever', help: 'Days to keep scans/reports before pruning. Empty = keep forever.' }),
        ],
      },
      {
        title: 'Platform',
        fields: [
          tog('require_api_key', 'Require API key', 'Platform API endpoints demand an X-API-Key (the GUI provisions its own system key).'),
          tog('auto_register', 'Auto-register discoveries', 'Automatically register newly discovered assets with the platform.'),
          num('shard_count', 'Shard count', { help: 'Total worker shards for distributed scans (this node is one shard).' }),
          num('shard_index', 'Shard index', { help: '0-based index of this node within the shard set.' }),
        ],
      },
      {
        title: 'Persistence & monitoring',
        fields: [
          tog('enable_bulk_persist', 'Bulk persistence', 'Batch database writes during scans for speed.'),
          tog('enable_wal', 'SQLite WAL mode', 'Enable write-ahead logging on the local database.'),
          tog('enable_monitor', 'Continuous monitoring', 'Diff each scan against the previous one and alert on new risk.'),
          tog('enable_notify', 'Notify on findings', 'Send notifications (see API Keys for webhook endpoints) on confirmed vulnerabilities.'),
        ],
      },
    ],
  },
]

const LEGACY_SECTION_MAP: Record<string, string> = {
  scanning: 'general', javascript: 'crawl', reporting: 'storage', advanced: 'general',
  auth: 'apikeys', integrations: 'apikeys', appearance: 'general', about: 'general',
}

function normalizeSection(id: string | undefined): string {
  if (!id) return 'general'
  if (SECTIONS.some((s) => s.id === id)) return id
  return LEGACY_SECTION_MAP[id] ?? 'general'
}

const CLEAR = '__enumerator_clear__'

function getVal(settings: Record<string, unknown>, key: string): unknown {
  if (key.startsWith('notify.')) {
    const sub = key.slice('notify.'.length)
    const notify = settings.notify
    if (notify && typeof notify === 'object') {
      return (notify as Record<string, unknown>)[sub] ?? null
    }
    return null
  }
  return settings[key] ?? null
}

function sectionKeys(section: SectionDef): string[] {
  return section.groups.flatMap((g) => g.fields.map((f) => f.key))
}

function coerceList(text: string): Array<number | string> {
  const tokens = text.split('\n').map((t) => t.trim()).filter(Boolean)
  if (!tokens.length) return []
  if (tokens.every((t) => /^-?\d+$/.test(t))) return tokens.map(Number)
  return tokens
}

function toYaml(value: unknown, indent: number): string {
  const pad = ' '.repeat(indent)
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return Object.entries(value)
      .map(([k, v]) => (v && typeof v === 'object'
        ? `${pad}${k}:\n${toYaml(v, indent + 2)}`
        : `${pad}${k}: ${v === CLEAR ? 'null' : JSON.stringify(v ?? null)}`))
      .join('\n')
  }
  if (Array.isArray(value)) {
    return value.map((x) => `${pad}- ${JSON.stringify(x)}`).join('\n')
  }
  return `${pad}${JSON.stringify(value ?? null)}`
}

function SettingsScreen({ subtabId }: { subtabId?: string }) {
  const navigate = useNavigate()
  const { getConfig, saveConfig } = useApi()
  const [settings, setSettings] = useState<Record<string, unknown>>({})
  const [original, setOriginal] = useState<Record<string, unknown>>({})
  const [secretsConfigured, setSecretsConfigured] = useState<Record<string, boolean>>({})
  const [revealed, setRevealed] = useState<Record<string, boolean>>({})
  const [isLoading, setIsLoading] = useState(true)
  const [isSaving, setIsSaving] = useState(false)
  const [saveStatus, setSaveStatus] = useState<'idle' | 'success' | 'error'>('idle')
  const [saveError, setSaveError] = useState('')
  const [activeSection, setActiveSection] = useState(() => normalizeSection(subtabId))

  const load = useCallback(async () => {
    const r = await getConfig()
    if (r?.status === 'ok' && r.config?.settings) {
      setSettings(r.config.settings)
      setOriginal({ ...r.config.settings })
    }
    if (r && typeof r.secrets_configured === 'object' && r.secrets_configured) {
      setSecretsConfigured(r.secrets_configured)
    }
    return r
  }, [getConfig])

  useEffect(() => {
    let cancelled = false
    load()
      .catch((e) => { if (!cancelled) { setSaveStatus('error'); setSaveError(e?.message || 'Failed to load config') } })
      .finally(() => { if (!cancelled) setIsLoading(false) })
    return () => { cancelled = true }
  }, [load])

  useEffect(() => {
    const next = normalizeSection(subtabId)
    if (next !== activeSection) setActiveSection(next)
  }, [subtabId, activeSection])

  const setVal = useCallback((key: string, value: unknown) => {
    setSettings((prev) => {
      if (key.startsWith('notify.')) {
        const sub = key.slice('notify.'.length)
        const notify = (prev.notify && typeof prev.notify === 'object'
          ? prev.notify
          : {}) as Record<string, unknown>
        return { ...prev, notify: { ...notify, [sub]: value } }
      }
      return { ...prev, [key]: value }
    })
  }, [])

  const dirtyKeys = useMemo(() => {
    const dirty = new Set<string>()
    for (const section of SECTIONS) {
      for (const key of sectionKeys(section)) {
        if (JSON.stringify(getVal(settings, key)) !== JSON.stringify(getVal(original, key))) {
          dirty.add(key)
        }
      }
    }
    return dirty
  }, [settings, original])

  const sectionDirty = useCallback((section: SectionDef) =>
    sectionKeys(section).some((k) => dirtyKeys.has(k)), [dirtyKeys])

  const configuredKeyCount = useMemo(() =>
    Object.values(secretsConfigured).filter(Boolean).length, [secretsConfigured])

  const handleSave = async () => {
    setIsSaving(true)
    setSaveStatus('idle')
    setSaveError('')
    try {
      const res = await saveConfig(settings)
      if (res?.status !== 'ok') throw new Error(res?.error || 'Failed to save')
      await load()
      setSaveStatus('success')
      setTimeout(() => setSaveStatus('idle'), 3000)
    } catch (e) {
      setSaveStatus('error')
      setSaveError(e instanceof Error && e.message ? e.message : 'Failed to save settings')
      setTimeout(() => setSaveStatus('idle'), 8000)
    } finally {
      setIsSaving(false)
    }
  }

  const handleRevert = () => { setSettings({ ...original }) }

  const handleExportYaml = () => {
    const clean = JSON.parse(JSON.stringify(settings, (_k, v) => (v === CLEAR ? null : v)))
    const blob = new Blob([toYaml(clean, 0)], { type: 'application/x-yaml' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'scanner-config.yaml'
    a.click()
    URL.revokeObjectURL(url)
  }

  const renderSecret = (field: FieldDef) => {
    const key = field.key
    const value = getVal(settings, key)
    const configured = !!secretsConfigured[key]
    const isClear = value === CLEAR
    const hasTyped = typeof value === 'string' && value.length > 0 && !isClear
    const status = isClear ? 'Will clear on save' : hasTyped ? 'Typed — saves on Save' : configured ? 'Configured' : 'Not set'
    const statusClass = isClear ? 'clear' : hasTyped || configured ? 'set' : 'unset'
    return (
      <div className={`settings-field ${field.wide ? 'wide' : ''}`} key={key}>
        <label htmlFor={key}>{field.label}</label>
        <div className="secret-row">
          <input
            id={key}
            type={revealed[key] ? 'text' : 'password'}
            value={isClear ? '' : ((value ?? '') as string | number)}
            placeholder={configured && !hasTyped ? 'Configured — type to replace' : 'Not set — paste value'}
            autoComplete="off"
            onChange={(e) => setVal(key, e.target.value)}
          />
          <button type="button" className="ghost secret-btn"
            onClick={() => setRevealed((p) => ({ ...p, [key]: !p[key] }))}>
            {revealed[key] ? 'Hide' : 'Show'}
          </button>
          <button type="button" className="ghost secret-btn" disabled={isClear || (!configured && !hasTyped)}
            onClick={() => setVal(key, CLEAR)}>
            Clear
          </button>
        </div>
        <span className={`secret-pill ${statusClass}`}>{status}</span>
        {field.help && <span className="field-help">{field.help}</span>}
      </div>
    )
  }

  const renderField = (field: FieldDef) => {
    const { key } = field
    const value = getVal(settings, key)
    const set = (v: unknown) => setVal(key, v)
    if (field.type === 'password') return renderSecret(field)
    if (field.type === 'toggle') {
      return (
        <label key={key} className="settings-field toggle-field">
          <span className="toggle-wrap">
            <input type="checkbox" checked={!!value} onChange={(e) => set(e.target.checked)} />
            <span className="toggle-track" aria-hidden="true" />
          </span>
          <span className="toggle-text">
            <span className="toggle-label">{field.label}</span>
            {field.help && <span className="field-help">{field.help}</span>}
          </span>
        </label>
      )
    }
    if (field.type === 'list') {
      const arr = Array.isArray(value) ? value : value == null ? [] : [value]
      return (
        <div key={key} className={`settings-field ${field.wide ? 'wide' : ''}`}>
          <label htmlFor={key}>{field.label}</label>
          <textarea id={key} rows={3} value={arr.join('\n')} onChange={(e) => set(coerceList(e.target.value))} />
          {field.help && <span className="field-help">{field.help}</span>}
        </div>
      )
    }
    if (field.type === 'json') {
      return (
        <div key={key} className={`settings-field ${field.wide ? 'wide' : ''}`}>
          <label htmlFor={key}>{field.label}</label>
          <textarea
            id={key}
            rows={4}
            value={JSON.stringify(value ?? {}, null, 2)}
            onChange={(e) => {
              try { set(JSON.parse(e.target.value)) } catch { /* keep previous until valid JSON */ }
            }}
          />
          {field.help && <span className="field-help">{field.help}</span>}
        </div>
      )
    }
    if (field.type === 'select') {
      return (
        <div key={key} className="settings-field">
          <label htmlFor={key}>{field.label}</label>
          <select id={key} value={String(value ?? '')} onChange={(e) => set(e.target.value)}>
            {(field.options ?? []).map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </select>
          {field.help && <span className="field-help">{field.help}</span>}
        </div>
      )
    }
    if (field.type === 'number') {
      const step = typeof value === 'number' && !Number.isInteger(value) ? 'any' : 1
      return (
        <div key={key} className="settings-field">
          <label htmlFor={key}>{field.label}</label>
          <div className="number-row">
            <input type="number" id={key} step={step} placeholder={field.placeholder}
              value={(value ?? '') as string | number}
              onChange={(e) => set(e.target.value === '' ? (field.nullable ? null : 0) : Number(e.target.value))} />
            {field.unit && <span className="field-unit">{field.unit}</span>}
          </div>
          {field.help && <span className="field-help">{field.help}</span>}
        </div>
      )
    }
    return (
      <div key={key} className={`settings-field ${field.wide ? 'wide' : ''}`}>
        <label htmlFor={key}>{field.label}</label>
        <input type="text" id={key} value={(value ?? '') as string | number} placeholder={field.placeholder}
          onChange={(e) => set(e.target.value)} />
        {field.help && <span className="field-help">{field.help}</span>}
      </div>
    )
  }

  const section = SECTIONS.find((s) => s.id === activeSection) ?? SECTIONS[0]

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
      <PageHeader title="Settings" description="Scanner configuration, grouped by function. Saved to config.yaml on the server." />

      <div className="settings-layout">
        <aside className="settings-sidebar">
          <nav className="settings-nav">
            {SECTIONS.map((s) => (
              <button key={s.id}
                className={`settings-nav-item ${activeSection === s.id ? 'active' : ''}`}
                onClick={() => navigate(`/system/settings/${s.id}`)}>
                <span className="nav-icon">{s.icon}</span>
                <span className="nav-label">{s.label}</span>
                {s.id === 'apikeys' && configuredKeyCount > 0 && (
                  <span className="nav-badge" title={`${configuredKeyCount} secret(s) configured`}>{configuredKeyCount}</span>
                )}
                {sectionDirty(s) && <span className="nav-dirty" title="Unsaved changes" />}
              </button>
            ))}
          </nav>
          <button
            type="button"
            className="settings-nav-item"
            onClick={() => navigate('/system/engines')}
            title="Install, validate and configure security engines"
          >
            <span className="nav-icon">🔧</span>
            <span className="nav-label">Engines</span>
          </button>
          <div className="settings-sidebar-note">
            Secrets are stored server-side and never sent back to the browser.
          </div>
        </aside>

        <main className="settings-main">
          <header className="settings-header">
            <div>
              <h2>{section.icon} {section.label}</h2>
              <p className="settings-blurb">{section.blurb}</p>
            </div>
            <div className="settings-actions">
              <button className="ghost" onClick={handleRevert} disabled={!dirtyKeys.size || isSaving}>Revert</button>
              <button onClick={handleExportYaml}>Export YAML</button>
              <button className="primary" onClick={handleSave} disabled={!dirtyKeys.size || isSaving}>
                {isSaving ? 'Saving…' : `Save changes${dirtyKeys.size ? ` (${dirtyKeys.size})` : ''}`}
              </button>
            </div>
          </header>

          {saveStatus === 'success' && <div className="save-notification success">Settings saved successfully</div>}
          {saveStatus === 'error' && <div className="save-notification error">{saveError || 'Failed to save settings'}</div>}

          <Panel title="Engines" subtitle="Engine management and configuration" className="settings-panel">
            <p className="settings-group-desc">
              Install, validate, configure and health-check the external security engines used by Enumerator.
            </p>
            <div className="settings-actions" style={{ justifyContent: 'flex-start' }}>
              <button className="primary" type="button" onClick={() => navigate('/system/engines')}>
                Manage Engines
              </button>
              <button className="ghost" type="button" onClick={() => navigate('/system/engines')}>
                Engine Configuration
              </button>
            </div>
          </Panel>

          {section.groups.map((group) => (
            <Panel key={group.title} title={group.title} className="settings-panel">
              {group.description && <p className="settings-group-desc">{group.description}</p>}
              <div className="settings-grid">
                {group.fields.map(renderField)}
              </div>
            </Panel>
          ))}
        </main>
      </div>
    </div>
  )
}

export default SettingsScreen
