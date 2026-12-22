export interface Module {
  id: string
  route: string
  label: string
  nav: string
  nav_label: string
  description: string
  primary_action: string | null
  has_charts: boolean
  has_graph: boolean
  metrics: Array<{ label: string; value: number | string }>
  subtabs: Subtab[]
}

export interface Subtab {
  id: string
  label: string
  columns: Column[]
}

export interface Column {
  key: string
  label: string
}

export interface NavGroup {
  label: string
  modules: string[]
}

export interface NavItem {
  id: string
  label: string
  modules: Array<{ id: string; label: string }>
  groups?: NavGroup[]
}

export const navigation: NavItem[] = [
  {
    id: 'overview',
    label: 'Dashboard',
    modules: [
      { id: 'dashboard', label: 'Dashboard' },
      { id: 'pipeline', label: 'Pipeline' },
      { id: 'analytics', label: 'Analytics' }
    ]
  },
  {
    id: 'target',
    label: 'Target',
    modules: [
      { id: 'target', label: 'Target' },
      { id: 'assets', label: 'Assets' },
      { id: 'scope-tester', label: 'Scope Tester' }
    ]
  },
  {
    id: 'recon',
    label: 'Recon',
    modules: [
      { id: 'recon', label: 'Recon' },
      { id: 'discovery', label: 'Discovery' },
      { id: 'dns', label: 'DNS' },
      { id: 'technologies', label: 'Technologies' },
      { id: 'fingerprints', label: 'Fingerprints' },
      { id: 'email', label: 'Email Intelligence' },
      { id: 'metadata', label: 'Domain Metadata' },
      { id: 'historical', label: 'Historical Data' },
    ]
  },
  {
    id: 'surface',
    label: 'Attack Surface',
    modules: [
      { id: 'attack-surface', label: 'Attack Surface' },
      { id: 'attack-paths', label: 'Attack Path Records' },
      { id: 'crawler', label: 'Web Crawler' },
      { id: 'api', label: 'APIs' },
      { id: 'graphql', label: 'GraphQL' },
      { id: 'parameters', label: 'Parameters' },
      { id: 'javascript', label: 'JavaScript' },
      { id: 'network', label: 'Network' },
      { id: 'cloud', label: 'Cloud' },
      { id: 'storage', label: 'Storage' },
      { id: 'apiexplorer', label: 'API Explorer' },
      { id: 'screenshots', label: 'Screenshots' },
      { id: 'browser-runs', label: 'Browser Runs' },
      { id: 'http-obs', label: 'HTTP Observations' }
    ],
    groups: [
      { label: 'Surface Mapping', modules: ['attack-surface', 'attack-paths', 'crawler', 'network', 'cloud', 'storage'] },
      { label: 'APIs & Content', modules: ['api', 'graphql', 'parameters', 'javascript', 'apiexplorer'] },
      { label: 'Observation', modules: ['screenshots', 'browser-runs', 'http-obs'] }
    ]
  },
  {
    id: 'security',
    label: 'Security',
    modules: [
      { id: 'security', label: 'Security Checks' },
      { id: 'active-confirm', label: 'Active Confirmation' },
      { id: 'detection', label: 'Detection' },
      { id: 'attackpath', label: 'Attack Paths' },
      { id: 'validate', label: 'Validation' },
      { id: 'quality', label: 'Quality' },
      { id: 'claims', label: 'Claims' },
      { id: 'auth', label: 'Authentication' },
      { id: 'authz', label: 'Authorization' },
      { id: 'misconfig', label: 'Misconfiguration' },
      { id: 'disclosure', label: 'Information Disclosure' },
      { id: 'headers', label: 'Headers' },
      { id: 'tls', label: 'TLS' },
      { id: 'csp', label: 'CSP' },
      { id: 'cors', label: 'CORS' },
      { id: 'takeover', label: 'Takeover' },
      { id: 'library-cve', label: 'Vulnerable Libraries' },
      { id: 'hostheader', label: 'Host Header' },
      { id: 'crlf', label: 'CRLF Injection' },
      { id: 'cache-deception', label: 'Cache Deception' },
      { id: 'graphql-depth', label: 'GraphQL Depth' },
      { id: 'idor-scale', label: 'IDOR Readiness' },
      { id: 'race', label: 'Race Conditions' },
      { id: 'smuggling', label: 'Request Smuggling' },
      { id: 'websocket', label: 'WebSocket CSWSH' },
      { id: 'upload-xss', label: 'Upload Stored XSS' },
      { id: 'openapi-ingest', label: 'OpenAPI Ingestion' },
      { id: 'content-discovery', label: 'Content Discovery' },
      { id: 'cms-pack', label: 'CMS / Framework Pack' },
      { id: 'pii-sweep', label: 'PII Sweep' },
      { id: 'takeover-enrich', label: 'Takeover Enrichment' },
      { id: 'jwt-attacks', label: 'JWT Attacks' },
      { id: 'ssrf-depth', label: 'SSRF Depth' },
      { id: 'dns-deep', label: 'DNS Deep (AXFR)' },
      { id: 'storage-probe', label: 'Storage Exposure' },
      { id: 'biz-logic', label: 'Business Logic' },
      { id: 'takeover-verify', label: 'Takeover Verify' },
      { id: 'dns-email', label: 'Email Auth Depth' },
      { id: 'auth-deep', label: 'Auth Deep-Dive' }
    ],
    groups: [
      { label: 'Core Checks', modules: ['security', 'active-confirm', 'detection', 'attackpath', 'validate', 'quality', 'claims'] },
      { label: 'Auth & Access', modules: ['auth', 'authz', 'auth-deep', 'misconfig', 'disclosure', 'headers', 'tls', 'csp', 'cors', 'jwt-attacks', 'hostheader'] },
      { label: 'Web Exploitation', modules: ['crlf', 'cache-deception', 'graphql-depth', 'idor-scale', 'race', 'smuggling', 'websocket', 'upload-xss', 'openapi-ingest', 'content-discovery', 'cms-pack', 'pii-sweep', 'biz-logic', 'ssrf-depth'] },
      { label: 'Infrastructure & Takeover', modules: ['takeover', 'takeover-enrich', 'takeover-verify', 'library-cve', 'dns-deep', 'dns-email', 'storage-probe'] }
    ]
  },
  {
    id: 'findings',
    label: 'Findings',
    modules: [
      { id: 'findings', label: 'Findings' },
      { id: 'evidence', label: 'Evidence' },
      { id: 'timeline', label: 'Timeline' },
      { id: 'reports', label: 'Reports' },
      { id: 'kb', label: 'Knowledge Base' },
      { id: 'dedupe', label: 'Dedupe' }
    ]
  },
  {
    id: 'intelligence',
    label: 'Intelligence',
    modules: [
      { id: 'intelligence', label: 'Intelligence' }
    ]
  },
  {
    id: 'automation',
    label: 'Automation',
    modules: [
      { id: 'workflows', label: 'Workflows' },
      { id: 'tasks', label: 'Tasks' },
      { id: 'schedule', label: 'Schedule' },
      { id: 'workers', label: 'Workers' },
      { id: 'jobs', label: 'Job Inspector' },
      { id: 'console', label: 'Console' },
      { id: 'runstore', label: 'Run Store' },
      { id: 'catalog', label: 'Module Catalog' },
      { id: 'reference', label: 'CLI Reference' }
    ],
    groups: [
      { label: 'Execution', modules: ['workflows', 'tasks', 'schedule', 'workers', 'jobs'] },
      { label: 'Operator Library', modules: ['console', 'runstore', 'catalog', 'reference'] }
    ]
  },
  {
    id: 'system',
    label: 'System',
    modules: [
      { id: 'integrations', label: 'Integrations' },
      { id: 'apikeys', label: 'API Keys' },
      { id: 'users', label: 'Users' },
      { id: 'settings', label: 'Settings' },
      { id: 'account', label: 'Account & Security' },
      { id: 'updater', label: 'Updater' },
      { id: 'backup', label: 'Backup & Database' },
      { id: 'tools', label: 'Tools' },
      { id: 'audit', label: 'Audit Log' },
      { id: 'health', label: 'System Health' },
      { id: 'contracts', label: 'Module Contracts' },
      { id: 'providers', label: 'Providers' }
    ],
    groups: [
      { label: 'Administration', modules: ['integrations', 'apikeys', 'users', 'account'] },
      { label: 'Configuration', modules: ['settings', 'tools', 'updater', 'backup'] },
      { label: 'Monitoring', modules: ['audit', 'health', 'contracts', 'providers'] }
    ]
  }
]

export const modules: Module[] = [
  {
    id: 'dashboard',
    route: 'dashboard.html',
    label: 'Dashboard',
    nav: 'overview',
    nav_label: 'Dashboard',
    description: 'Live program posture and queue state.',
    primary_action: null,
    has_charts: true,
    has_graph: false,
    // Metrics are populated from the live backend cards only (see ModuleScreen).
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Latest Findings',
        columns: [
          { key: 'subdomain', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'status', label: 'Status' }
        ]
      },
      {
        id: 'tasks',
        label: 'Queue',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'name', label: 'Task' },
          { key: 'status', label: 'Status' },
          { key: 'queue', label: 'Queue' }
        ]
      }
    ]
  },
  {
    id: 'target',
    route: 'target.html',
    label: 'Target',
    nav: 'target',
    nav_label: 'Target',
    description: 'Program, scope rules and target inventory.',
    primary_action: 'Run Recon',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'programs',
        label: 'Programs',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'name', label: 'Program' },
          { key: 'status', label: 'Status' }
        ]
      },
      {
        id: 'targets',
        label: 'Targets',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'value', label: 'Target' },
          { key: 'type', label: 'Type' },
          { key: 'criticality', label: 'Criticality' }
        ]
      },
      {
        id: 'scope',
        label: 'Scope Rules',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'kind', label: 'Type' },
          { key: 'target_type', label: 'Target Type' },
          { key: 'value', label: 'Value' }
        ]
      }
    ]
  },
  {
    id: 'assets',
    route: 'assets.html',
    label: 'Assets',
    nav: 'target',
    nav_label: 'Target',
    description: 'Discovered assets and their properties.',
    primary_action: 'Run Correlation',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'all',
        label: 'All Assets',
        columns: [
          { key: 'value', label: 'Asset' },
          { key: 'type', label: 'Type' },
          { key: 'criticality', label: 'Criticality' }
        ]
      },
      {
        id: 'network',
        label: 'Network Assets',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'ip', label: 'IP' },
          { key: 'asn', label: 'ASN' },
          { key: 'org', label: 'Organization' }
        ]
      },
      {
        id: 'applications',
        label: 'Applications',
        columns: [
          { key: 'name', label: 'Application' },
          { key: 'asset_value', label: 'Asset' }
        ]
      },
      {
        id: 'relationships',
        label: 'Relationships',
        columns: [
          { key: 'source', label: 'Source' },
          { key: 'relation', label: 'Relation' },
          { key: 'target', label: 'Target' }
        ]
      }
    ]
  },
  {
    id: 'recon',
    route: 'recon.html',
    label: 'Recon',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Passive and active reconnaissance results.',
    primary_action: 'Run Recon',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'passive',
        label: 'Passive Discovery',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'kind', label: 'Kind' },
          { key: 'query', label: 'Query' },
          { key: 'status', label: 'Status' }
        ]
      },
      {
        id: 'active',
        label: 'Active Discovery',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'source_kind', label: 'Source' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'certs',
        label: 'Certificate Transparency',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'source_kind', label: 'Source' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'subdomains',
        label: 'Subdomains',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'source_kind', label: 'Source' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'tech',
        label: 'Technology Detection',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'technology', label: 'Technology' },
          { key: 'version', label: 'Version' },
          { key: 'source', label: 'Source' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'urls',
        label: 'Crawled URLs',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'status_code', label: 'Status' },
          { key: 'content_type', label: 'Content Type' },
          { key: 'depth', label: 'Depth' },
          { key: 'source', label: 'Source' }
        ]
      },
      {
        id: 'endpoints',
        label: 'Endpoints',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'resource_type', label: 'Type' },
          { key: 'status_code', label: 'Status' },
          { key: 'depth', label: 'Depth' },
          { key: 'parent', label: 'Parent' }
        ]
      },
      {
        id: 'parameters',
        label: 'Parameters',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'source', label: 'Source' },
          { key: 'depth', label: 'Depth' },
          { key: 'status_code', label: 'Status' }
        ]
      },
      {
        id: 'forms',
        label: 'Forms',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'resource_type', label: 'Type' },
          { key: 'depth', label: 'Depth' },
          { key: 'source', label: 'Source' }
        ]
      },
      {
        id: 'javascript',
        label: 'JavaScript',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'resource_type', label: 'Type' },
          { key: 'status_code', label: 'Status' },
          { key: 'depth', label: 'Depth' },
          { key: 'parent', label: 'Parent' }
        ]
      },
      {
        id: 'assets',
        label: 'Assets',
        columns: [
          { key: 'asset_value', label: 'URL' },
          { key: 'resource_type', label: 'Type' },
          { key: 'content_type', label: 'Content Type' },
          { key: 'content_length', label: 'Size' },
          { key: 'depth', label: 'Depth' }
        ]
      }
    ]
  },
  {
    id: 'discovery',
    route: 'discovery.html',
    label: 'Discovery',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Subdomain and asset discovery results.',
    primary_action: 'Run Discovery',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'subdomains',
        label: 'Subdomains',
        columns: [
          { key: 'host', label: 'Host' },
          { key: 'service', label: 'Service' },
          { key: 'status', label: 'Status' },
          { key: 'last_seen', label: 'Last Seen' }
        ]
      },
      {
        id: 'assets',
        label: 'Discovered Assets',
        columns: [
          { key: 'value', label: 'Asset' },
          { key: 'type', label: 'Type' },
          { key: 'criticality', label: 'Criticality' }
        ]
      }
    ]
  },
  {
    id: 'dns',
    route: 'dns.html',
    label: 'DNS',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'DNS records and certificate intelligence.',
    primary_action: 'Run DNS Collection',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'records',
        label: 'Records',
        columns: [
          { key: 'record_type', label: 'Type' },
          { key: 'name', label: 'Name' },
          { key: 'value', label: 'Value' },
          { key: 'ttl', label: 'TTL' }
        ]
      },
      {
        id: 'dnsx',
        label: 'DNS Resolution (dnsx)',
        columns: [
          { key: 'record_type', label: 'Type' },
          { key: 'name', label: 'Name' },
          { key: 'value', label: 'Value' },
          { key: 'ttl', label: 'TTL' }
        ]
      },
      {
        id: 'certs',
        label: 'Certificates',
        columns: [
          { key: 'subject', label: 'Subject' },
          { key: 'issuer', label: 'Issuer' },
          { key: 'not_after', label: 'Not After' }
        ]
      }
    ]
  },
  {
    id: 'technologies',
    route: 'technologies.html',
    label: 'Technologies',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Detected technology stacks.',
    primary_action: 'Run Web',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'stacks',
        label: 'Stacks',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'name', label: 'Technology' },
          { key: 'category', label: 'Category' },
          { key: 'version', label: 'Version' }
        ]
      }
    ]
  },
  {
    id: 'email',
    route: 'email.html',
    label: 'Email Intelligence',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Mail routing, authentication and metadata.',
    primary_action: 'Run Email',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'infra',
        label: 'Mail Infrastructure',
        columns: [
          { key: 'domain', label: 'Domain' },
          { key: 'provider', label: 'Provider' },
          { key: 'mx', label: 'MX' },
          { key: 'spf', label: 'SPF' },
          { key: 'dmarc', label: 'DMARC' }
        ]
      },
      {
        id: 'findings',
        label: 'Mail Findings',
        columns: [
          { key: 'domain', label: 'Domain' },
          { key: 'check', label: 'Check' },
          { key: 'severity', label: 'Severity' },
          { key: 'score', label: 'Score' }
        ]
      }
    ]
  },
  {
    id: 'metadata',
    route: 'metadata.html',
    label: 'Domain Metadata',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Registrar, WHOIS and ASN metadata for collected domains.',
    primary_action: 'Run Email',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'meta',
        label: 'Domain Metadata',
        columns: [
          { key: 'domain', label: 'Domain' },
          { key: 'registrar', label: 'Registrar' },
          { key: 'country', label: 'Country' },
          { key: 'asn', label: 'ASN' }
        ]
      },
      {
        id: 'whois',
        label: 'WHOIS',
        columns: [
          { key: 'domain', label: 'Domain' },
          { key: 'registrar', label: 'Registrar' },
          { key: 'registrant_org', label: 'Registrant' }
        ]
      }
    ]
  },
  {
    id: 'historical',
    route: 'historical.html',
    label: 'Historical Data',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'First/last seen web URLs and changes.',
    primary_action: 'Run Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'historical',
        label: 'Historical URLs',
        columns: [
          { key: 'url', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'status', label: 'Status' },
          { key: 'first_seen', label: 'First Seen' },
          { key: 'last_seen', label: 'Last Seen' }
        ]
      }
    ]
  },
  {
    id: 'attack-surface',
    route: 'attack-surface.html',
    label: 'Attack Surface',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Domains, subdomains, applications, APIs and risk.',
    primary_action: 'Run Correlation',
    has_charts: false,
    has_graph: true,
    metrics: [],
    subtabs: [
      {
        id: 'domains',
        label: 'Domains',
        columns: [
          { key: 'value', label: 'Domain' },
          { key: 'type', label: 'Type' },
          { key: 'criticality', label: 'Criticality' }
        ]
      },
      {
        id: 'subdomains',
        label: 'Subdomains',
        columns: [
          { key: 'host', label: 'Host' },
          { key: 'service', label: 'Service' },
          { key: 'status', label: 'Status' }
        ]
      },
      {
        id: 'applications',
        label: 'Applications',
        columns: [
          { key: 'name', label: 'Application' },
          { key: 'asset_value', label: 'Asset' },
          { key: 'tech', label: 'Technology' }
        ]
      },
      {
        id: 'apis',
        label: 'APIs',
        columns: [
          { key: 'method', label: 'Method' },
          { key: 'path', label: 'Path' },
          { key: 'auth', label: 'Auth' }
        ]
      },
      {
        id: 'technologies',
        label: 'Technologies',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'name', label: 'Technology' },
          { key: 'version', label: 'Version' }
        ]
      },
      {
        id: 'relationships',
        label: 'Relationships',
        columns: [
          { key: 'source', label: 'Source' },
          { key: 'relation', label: 'Relation' },
          { key: 'target', label: 'Target' }
        ]
      },
      {
        id: 'risk',
        label: 'Risk Ranking',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'subdomain', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'score', label: 'Score' }
        ]
      }
    ]
  },
  {
    id: 'attack-paths',
    route: 'attack-paths.html',
    label: 'Attack Path Records',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Chained vulnerability paths and lateral movement.',
    primary_action: 'Run Correlation',
    has_charts: false,
    has_graph: true,
    metrics: [],
    subtabs: [
      {
        id: 'graph',
        label: 'Relationship Graph',
        columns: [
          { key: 'source', label: 'Source' },
          { key: 'relation', label: 'Relation' },
          { key: 'target', label: 'Target' }
        ]
      },
      {
        id: 'assets',
        label: 'Assets',
        columns: [
          { key: 'value', label: 'Asset' },
          { key: 'type', label: 'Type' },
          { key: 'criticality', label: 'Criticality' }
        ]
      }
    ]
  },
  {
    id: 'crawler',
    route: 'crawler.html',
    label: 'Web Crawler',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Crawl jobs, URLs, endpoints and forms.',
    primary_action: 'Start Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'urls',
        label: 'URLs',
        columns: [
          { key: 'url', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'status', label: 'Status' }
        ]
      },
      {
        id: 'endpoints',
        label: 'Endpoints',
        columns: [
          { key: 'method', label: 'Method' },
          { key: 'path', label: 'Path' },
          { key: 'auth', label: 'Auth' }
        ]
      },
      {
        id: 'params',
        label: 'Parameters',
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'location', label: 'Location' },
          { key: 'value', label: 'Value' }
        ]
      },
      {
        id: 'js',
        label: 'JavaScript',
        columns: [
          { key: 'url', label: 'URL' },
          { key: 'size', label: 'Size' },
          { key: 'sha256', label: 'SHA256' }
        ]
      },
      {
        id: 'forms',
        label: 'Forms',
        columns: [
          { key: 'url', label: 'URL' },
          { key: 'method', label: 'Method' },
          { key: 'action', label: 'Action' }
        ]
      },
      {
        id: 'jobs',
        label: 'Jobs',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'seed', label: 'Seed' },
          { key: 'status', label: 'Status' },
          { key: 'pages', label: 'Pages' }
        ]
      }
    ]
  },
  {
    id: 'api',
    route: 'api.html',
    label: 'APIs',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'API specs, REST/GraphQL endpoints, and test evidence.',
    primary_action: 'Run Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'specs',
        label: 'Specifications',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'format', label: 'Format' },
          { key: 'source', label: 'Source' },
          { key: 'content_hash', label: 'SHA256' }
        ]
      },
      {
        id: 'rest',
        label: 'REST',
        columns: [
          { key: 'method', label: 'Method' },
          { key: 'path', label: 'Path' },
          { key: 'auth_type', label: 'Auth' },
          { key: 'source', label: 'Source' }
        ]
      },
      {
        id: 'graphql',
        label: 'GraphQL',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'endpoint_id', label: 'Endpoint' },
          { key: 'schema_hash', label: 'Schema Hash' },
          { key: 'types', label: 'Types' }
        ]
      },
      {
        id: 'tests',
        label: 'API Tests',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'endpoint_id', label: 'Endpoint' },
          { key: 'kind', label: 'Kind' },
          { key: 'status', label: 'Status' },
          { key: 'created_at', label: 'Timestamp' }
        ]
      },
      {
        id: 'profiles',
        label: 'Access Profiles',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'name', label: 'Name' },
          { key: 'role', label: 'Role' },
          { key: 'user_ref', label: 'User' },
          { key: 'scopes', label: 'Scopes' }
        ]
      },
      {
        id: 'access',
        label: 'Access Tests',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'endpoint_id', label: 'Endpoint' },
          { key: 'kind', label: 'Kind' },
          { key: 'status', label: 'Status' },
          { key: 'created_at', label: 'Timestamp' }
        ]
      },
      {
        id: 'map',
        label: 'Permission Map',
        columns: [
          { key: 'endpoint_id', label: 'Endpoint' },
          { key: 'role', label: 'Role' },
          { key: 'method', label: 'Method' },
          { key: 'allowed', label: 'Allowed' },
          { key: 'status', label: 'Status' }
        ]
      }
    ]
  },
  {
    id: 'graphql',
    route: 'graphql.html',
    label: 'GraphQL',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'GraphQL endpoint candidates from stored APIs.',
    primary_action: 'Run Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'endpoints',
        label: 'GraphQL Endpoints',
        columns: [
          { key: 'method', label: 'Method' },
          { key: 'path', label: 'Path' },
          { key: 'auth_type', label: 'Auth' },
          { key: 'source', label: 'Source' }
        ]
      },
      {
        id: 'schemas',
        label: 'Schemas',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'endpoint_id', label: 'Endpoint' },
          { key: 'schema_hash', label: 'Schema Hash' },
          { key: 'types', label: 'Types' },
          { key: 'queries', label: 'Queries' }
        ]
      }
    ]
  },
  {
    id: 'parameters',
    route: 'parameters.html',
    label: 'Parameters',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Parameters discovered in URLs and forms.',
    primary_action: 'Run Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'params',
        label: 'Parameters',
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'location', label: 'Location' },
          { key: 'value', label: 'Value' },
          { key: 'source', label: 'Source' }
        ]
      }
    ]
  },
  {
    id: 'javascript',
    route: 'javascript.html',
    label: 'JavaScript',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'JavaScript files and extracted secrets.',
    primary_action: 'Run Crawl',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'files',
        label: 'Files',
        columns: [
          { key: 'url', label: 'URL' },
          { key: 'size', label: 'Size' },
          { key: 'sha256', label: 'SHA256' },
          { key: 'source_map_url', label: 'Source Map' }
        ]
      },
      {
        id: 'endpoints',
        label: 'Endpoints',
        columns: [
          { key: 'method', label: 'Method' },
          { key: 'url', label: 'URL' },
          { key: 'line', label: 'Line' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'secrets',
        label: 'Secret Candidates',
        columns: [
          { key: 'kind', label: 'Kind' },
          { key: 'redacted_preview', label: 'Preview' },
          { key: 'entropy', label: 'Entropy' },
          { key: 'line', label: 'Line' }
        ]
      },
      {
        id: 'libraries',
        label: 'Libraries',
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'version', label: 'Version' },
          { key: 'source', label: 'Source' }
        ]
      }
    ]
  },
  {
    id: 'network',
    route: 'network.html',
    label: 'Network',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Ports, services and network exposures.',
    primary_action: 'Run Network',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'ports',
        label: 'Ports',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'ip', label: 'IP' },
          { key: 'port', label: 'Port' },
          { key: 'protocol', label: 'Protocol' },
          { key: 'state', label: 'State' },
          { key: 'service', label: 'Service' },
          { key: 'version', label: 'Version' },
          { key: 'last_seen', label: 'Last Seen' }
        ]
      },
      {
        id: 'services',
        label: 'Services',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'ip', label: 'IP' },
          { key: 'port', label: 'Port' },
          { key: 'protocol', label: 'Protocol' },
          { key: 'service', label: 'Service' },
          { key: 'category', label: 'Category' },
          { key: 'version', label: 'Version' },
          { key: 'risk_level', label: 'Risk' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'exposures',
        label: 'Exposures',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'exposure_type', label: 'Type' },
          { key: 'severity', label: 'Severity' },
          { key: 'score', label: 'Score' }
        ]
      },
      {
        id: 'banners',
        label: 'Banners',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'ip', label: 'IP' },
          { key: 'port', label: 'Port' },
          { key: 'protocol', label: 'Protocol' },
          { key: 'raw', label: 'Banner' },
          { key: 'digest', label: 'Digest' }
        ]
      },
      {
        id: 'assets',
        label: 'Network Assets',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'ip', label: 'IP' },
          { key: 'asn', label: 'ASN' },
          { key: 'org', label: 'Organization' }
        ]
      },
      {
        id: 'history',
        label: 'History',
        columns: [
          { key: 'created_at', label: 'When' },
          { key: 'event', label: 'Event' },
          { key: 'asset_value', label: 'Asset' },
          { key: 'new_value', label: 'Detail' },
          { key: 'source', label: 'Source' }
        ]
      }
    ]
  },
  {
    id: 'cloud',
    route: 'cloud.html',
    label: 'Cloud',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Cloud and CDN assets from network records.',
    primary_action: 'Run Network',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'cloud',
        label: 'Cloud Assets',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'cloud', label: 'Cloud' },
          { key: 'asn', label: 'ASN' },
          { key: 'org', label: 'Organization' }
        ]
      }
    ]
  },
  {
    id: 'storage',
    route: 'storage.html',
    label: 'Storage',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Storage-related exposures and assets.',
    primary_action: 'Run Network',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'storage',
        label: 'Storage Exposures',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'exposure_type', label: 'Type' },
          { key: 'severity', label: 'Severity' },
          { key: 'score', label: 'Score' }
        ]
      }
    ]
  },
  {
    id: 'security',
    route: 'security.html',
    label: 'Security Checks',
    nav: 'security',
    nav_label: 'Security',
    description: 'Security check runs, evidence and findings.',
    primary_action: 'Run All Checks',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'auth',
    route: 'auth.html',
    label: 'Authentication',
    nav: 'security',
    nav_label: 'Security',
    description: 'Authentication check results.',
    primary_action: 'Run Auth Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'authz',
    route: 'authz.html',
    label: 'Authorization',
    nav: 'security',
    nav_label: 'Security',
    description: 'Authorization check results.',
    primary_action: 'Run Authz Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'misconfig',
    route: 'misconfig.html',
    label: 'Misconfiguration',
    nav: 'security',
    nav_label: 'Security',
    description: 'Misconfiguration check results.',
    primary_action: 'Run Misconfig Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'disclosure',
    route: 'disclosure.html',
    label: 'Information Disclosure',
    nav: 'security',
    nav_label: 'Security',
    description: 'Information disclosure check results.',
    primary_action: 'Run Disclosure Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'headers',
    route: 'headers.html',
    label: 'Headers',
    nav: 'security',
    nav_label: 'Security',
    description: 'Security header analysis.',
    primary_action: 'Run Headers Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      },
      {
        id: 'http',
        label: 'HTTP',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'key', label: 'Header' },
          { key: 'value', label: 'Value' },
          { key: 'severity', label: 'Severity' },
          { key: 'rule_id', label: 'Rule' }
        ]
      }
    ]
  },
  {
    id: 'tls',
    route: 'tls.html',
    label: 'TLS',
    nav: 'security',
    nav_label: 'Security',
    description: 'TLS configuration and certificate analysis.',
    primary_action: 'Run TLS Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'csp',
    route: 'csp.html',
    label: 'CSP',
    nav: 'security',
    nav_label: 'Security',
    description: 'Content Security Policy analysis.',
    primary_action: 'Run CSP Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      },
      {
        id: 'http',
        label: 'HTTP',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'key', label: 'Header' },
          { key: 'value', label: 'Value' },
          { key: 'severity', label: 'Severity' },
          { key: 'rule_id', label: 'Rule' }
        ]
      }
    ]
  },
  {
    id: 'cors',
    route: 'cors.html',
    label: 'CORS',
    nav: 'security',
    nav_label: 'Security',
    description: 'CORS misconfiguration analysis.',
    primary_action: 'Run CORS Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'takeover',
    route: 'takeover.html',
    label: 'Takeover',
    nav: 'security',
    nav_label: 'Security',
    description: 'Subdomain takeover vulnerability checks.',
    primary_action: 'Run Takeover',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'candidates',
        label: 'Candidates',
        columns: [
          { key: 'host', label: 'Host' },
          { key: 'service', label: 'Service' },
          { key: 'status', label: 'Status' },
          { key: 'severity', label: 'Severity' }
        ]
      },
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'subdomain', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'status', label: 'Status' }
        ]
      }
    ]
  },
  {
    id: 'library-cve',
    route: 'library-cve.html',
    label: 'Vulnerable Libraries',
    nav: 'security',
    nav_label: 'Security',
    description: 'Known-CVE mapping for detected JavaScript libraries.',
    primary_action: 'Run Library CVE Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'hostheader',
    route: 'hostheader.html',
    label: 'Host Header',
    nav: 'security',
    nav_label: 'Security',
    description: 'Host / X-Forwarded-Host injection check.',
    primary_action: 'Run Host Header Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'crlf',
    route: 'crlf.html',
    label: 'CRLF Injection',
    nav: 'security',
    nav_label: 'Security',
    description: 'CRLF / HTTP header injection check.',
    primary_action: 'Run CRLF Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'cache-deception',
    route: 'cache-deception.html',
    label: 'Cache Deception',
    nav: 'security',
    nav_label: 'Security',
    description: 'Web cache deception exposure check.',
    primary_action: 'Run Cache Deception Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'graphql-depth',
    route: 'graphql-depth.html',
    label: 'GraphQL Depth',
    nav: 'security',
    nav_label: 'Security',
    description: 'GraphQL introspection and field-suggestion leak check.',
    primary_action: 'Run GraphQL Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'idor-scale',
    route: 'idor-scale.html',
    label: 'IDOR Readiness',
    nav: 'security',
    nav_label: 'Security',
    description: 'Two-identity IDOR/BOLA readiness over stored auth profiles.',
    primary_action: 'Run IDOR Readiness Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'race',
    route: 'race.html',
    label: 'Race Conditions',
    nav: 'security',
    nav_label: 'Security',
    description: 'Concurrency race probe (opt-in: ENUMERATOR_ENABLE_RACE=1).',
    primary_action: 'Run Race Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'smuggling',
    route: 'smuggling.html',
    label: 'Request Smuggling',
    nav: 'security',
    nav_label: 'Security',
    description: 'CL.TE request smuggling probe (opt-in: ENUMERATOR_ENABLE_SMUGGLING=1).',
    primary_action: 'Run Smuggling Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'websocket',
    route: 'websocket.html',
    label: 'WebSocket CSWSH',
    nav: 'security',
    nav_label: 'Security',
    description: 'WebSocket cross-origin handshake probe (opt-in: ENUMERATOR_ENABLE_WEBSOCKET=1).',
    primary_action: 'Run WebSocket Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'upload-xss',
    route: 'upload-xss.html',
    label: 'Upload Stored XSS',
    nav: 'security',
    nav_label: 'Security',
    description: 'Discovered-endpoint upload probes: stored SVG/HTML XSS and dangerous-extension acceptance. GUI runs enable the probe explicitly; full scans need ENUMERATOR_ENABLE_UPLOAD_XSS=1.',
    primary_action: 'Run Upload XSS Check',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'endpoints',
        label: 'Endpoints',
        columns: [
          { key: 'endpoint', label: 'Endpoint' },
          { key: 'field', label: 'Field' },
          { key: 'source', label: 'Source' },
          { key: 'probes', label: 'Probes' },
          { key: 'accepted', label: 'Accepted' },
          { key: 'active_served', label: 'Active Served' },
          { key: 'dangerous_accepted', label: 'Dangerous Accepted' }
        ]
      },
      {
        id: 'probes',
        label: 'Probes',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'probe_id', label: 'Probe' },
          { key: 'endpoint', label: 'Endpoint' },
          { key: 'field', label: 'Field' },
          { key: 'filename', label: 'Filename' },
          { key: 'status', label: 'Status' },
          { key: 'accepted', label: 'Accepted' },
          { key: 'fetch_url', label: 'Fetched URL' },
          { key: 'fetch_content_type', label: 'Fetch Content-Type' },
          { key: 'marker_in_fetch', label: 'Marker Retrieved' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'openapi-ingest',
    route: 'openapi-ingest.html',
    label: 'OpenAPI Ingestion',
    nav: 'security',
    nav_label: 'Security',
    description: 'Ingest OpenAPI/Swagger specs into API + parameter intel.',
    primary_action: 'Run OpenAPI Ingestion',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'content-discovery',
    route: 'content-discovery.html',
    label: 'Content Discovery',
    nav: 'security',
    nav_label: 'Security',
    description: 'Backup/source file probing with a 404 baseline.',
    primary_action: 'Run Content Discovery',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'cms-pack',
    route: 'cms-pack.html',
    label: 'CMS / Framework Pack',
    nav: 'security',
    nav_label: 'Security',
    description: 'CMS and framework exposure probes (wp-json, actuator, jenkins, grafana).',
    primary_action: 'Run CMS Pack',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'pii-sweep',
    route: 'pii-sweep.html',
    label: 'PII Sweep',
    nav: 'security',
    nav_label: 'Security',
    description: 'Offline sweep of crawled content for PII and secrets.',
    primary_action: 'Run PII Sweep',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'takeover-enrich',
    route: 'takeover-enrich.html',
    label: 'Takeover Enrichment',
    nav: 'security',
    nav_label: 'Security',
    description: 'Dangling-CNAME enrichment from DNS + certificate SANs.',
    primary_action: 'Run Takeover Enrichment',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'jwt-attacks',
    route: 'jwt-attacks.html',
    label: 'JWT Attacks',
    nav: 'security',
    nav_label: 'Security',
    description: 'Offline JWT weak-HMAC cracking and untrusted header checks.',
    primary_action: 'Run JWT Attacks',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'ssrf-depth',
    route: 'ssrf-depth.html',
    label: 'SSRF Depth',
    nav: 'security',
    nav_label: 'Security',
    description: 'Cloud-metadata SSRF canary probes (opt-in: ENUMERATOR_ENABLE_SSRF_DEPTH=1).',
    primary_action: 'Run SSRF Depth',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'dns-deep',
    route: 'dns-deep.html',
    label: 'DNS Deep (AXFR)',
    nav: 'security',
    nav_label: 'Security',
    description: 'DNS zone-transfer attempt (opt-in: ENUMERATOR_ENABLE_DNS_DEEP=1).',
    primary_action: 'Run DNS Deep',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'storage-probe',
    route: 'storage-probe.html',
    label: 'Storage Exposure',
    nav: 'security',
    nav_label: 'Security',
    description: 'Public cloud-bucket probing (opt-in: ENUMERATOR_ENABLE_STORAGE_PROBE=1).',
    primary_action: 'Run Storage Probe',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'biz-logic',
    route: 'biz-logic.html',
    label: 'Business Logic',
    nav: 'security',
    nav_label: 'Security',
    description: 'Price/quantity/coupon tampering probes (opt-in: ENUMERATOR_ENABLE_BIZ_LOGIC=1).',
    primary_action: 'Run Business Logic',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'takeover-verify',
    route: 'takeover-verify.html',
    label: 'Takeover Verify',
    nav: 'security',
    nav_label: 'Security',
    description: 'Probes dangling CNAMEs for claimable services (opt-in: ENUMERATOR_ENABLE_TAKEOVER_VERIFY=1).',
    primary_action: 'Run Takeover Verify',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'dns-email',
    route: 'dns-email.html',
    label: 'Email Auth Depth',
    nav: 'security',
    nav_label: 'Security',
    description: 'Scores missing/weak SPF, DMARC and DKIM records (opt-in: ENUMERATOR_ENABLE_DNS_EMAIL=1).',
    primary_action: 'Run DNS Email Depth',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'title', label: 'Title' },
          { key: 'asset', label: 'Asset' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'evidence',
        label: 'Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'intelligence',
    route: 'intelligence.html',
    label: 'Intelligence',
    nav: 'intelligence',
    nav_label: 'Intelligence',
    description: 'Program understanding, scoring, correlations, reasoning and research notes.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      { id: 'summary', label: 'Summary', columns: [] },
      { id: 'understand', label: 'Understand', columns: [] },
      { id: 'ask', label: 'Ask', columns: [] },
      { id: 'hypotheses', label: 'Hypotheses', columns: [] },
      { id: 'deep', label: 'Deep Assessment', columns: [] },
      { id: 'source', label: 'Source Assessment', columns: [] },
      { id: 'priorities', label: 'Priorities', columns: [] },
      { id: 'entities', label: 'Entities', columns: [] },
      { id: 'correlations', label: 'Correlations', columns: [] },
      { id: 'reasoning', label: 'Reasoning', columns: [] },
      { id: 'notes', label: 'Notes', columns: [] },
      { id: 'pipelines', label: 'Pipelines', columns: [] },
      { id: 'events', label: 'Events', columns: [] },
      { id: 'snapshots', label: 'Snapshots', columns: [] },
      { id: 'scores', label: 'Scores', columns: [] },
      { id: 'records', label: 'Records', columns: [] },
      { id: 'evidence', label: 'Evidence', columns: [] },
      { id: 'graph', label: 'Graph', columns: [] },
      { id: 'report', label: 'Report', columns: [] },
    ]
  },
  {
    id: 'auth-deep',
    route: 'auth-deep.html',
    label: 'Auth Deep-Dive',
    nav: 'security',
    nav_label: 'Security',
    description: 'Auth profiles, sessions, flows, test-login and JWT analysis.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      { id: 'profiles', label: 'Auth Profiles', columns: [] },
      { id: 'sessions', label: 'Sessions', columns: [] },
      { id: 'flows', label: 'Auth Flows', columns: [] },
      { id: 'test-login', label: 'Test Login', columns: [] },
      { id: 'jwt', label: 'JWT Analyze', columns: [] },
      { id: 'analyze', label: 'Analyze', columns: [] },
    ]
  },
  {
    id: 'browser-runs',
    route: 'browser-runs.html',
    label: 'Browser Runs',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Playwright browser automation runs and step results.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
    ]
  },
  {
    id: 'http-obs',
    route: 'http-obs.html',
    label: 'HTTP Observations',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Stored HTTP observations and re-analysis jobs.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
    ]
  },
  {
    id: 'audit',
    route: 'audit.html',
    label: 'Audit Log',
    nav: 'system',
    nav_label: 'System',
    description: 'Immutable audit trail and security-event log.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
    ]
  },
  {
    id: 'health',
    route: 'health.html',
    label: 'System Health',
    nav: 'system',
    nav_label: 'System',
    description: 'Database health, queue stats, workers and severity distribution.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
    ]
  },
  {
    id: 'contracts',
    route: 'contracts.html',
    label: 'Module Contracts',
    nav: 'system',
    nav_label: 'System',
    description: 'Registered module contracts, health, shared knowledge and platform events.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'modules',
        label: 'Module Contracts',
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'version', label: 'Version' },
          { key: 'category', label: 'Category' },
          { key: 'purpose', label: 'Purpose' },
          { key: 'capabilities', label: 'Capabilities' },
          { key: 'status', label: 'Status' },
          { key: 'last_run', label: 'Last Run' },
          { key: 'executions', label: 'Executions' },
          { key: 'errors', label: 'Errors' }
        ]
      },
      {
        id: 'knowledge',
        label: 'Knowledge',
        columns: [
          { key: 'kind', label: 'Kind' },
          { key: 'asset_value', label: 'Asset' },
          { key: 'source', label: 'Source' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'events',
        label: 'Events',
        columns: [
          { key: 'created_at', label: 'When' },
          { key: 'kind', label: 'Event' },
          { key: 'source_module', label: 'Source' },
          { key: 'asset', label: 'Asset' },
          { key: 'program_id', label: 'Program' }
        ]
      }
    ]
  },
  {
    id: 'providers',
    route: 'providers.html',
    label: 'Providers',
    nav: 'system',
    nav_label: 'System',
    description: 'Recon provider distribution across assets.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
    ]
  },
  {
    id: 'findings',
    route: 'findings.html',
    label: 'Findings',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'All findings across checks with triage.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'findings',
        label: 'Findings',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'subdomain', label: 'Asset' },
          { key: 'service', label: 'Service' },
          { key: 'severity', label: 'Severity' },
          { key: 'confidence', label: 'Confidence' },
          { key: 'status', label: 'Status' },
          { key: 'assignee', label: 'Assignee' },
          { key: 'evidence', label: 'Evidence' },
          { key: 'created_at', label: 'Created' },
          { key: 'updated_at', label: 'Updated' }
        ]
      }
    ]
  },
  {
    id: 'evidence',
    route: 'evidence.html',
    label: 'Evidence',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'Evidence records for all findings.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'all',
        label: 'All Evidence',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'finding_id', label: 'Finding' },
          { key: 'check_name', label: 'Check' },
          { key: 'asset', label: 'Asset' },
          { key: 'description', label: 'Description' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'timeline',
    route: 'timeline.html',
    label: 'Timeline',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'Temporal view of findings and events.',
    primary_action: null,
    has_charts: true,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'timeline',
        label: 'Timeline',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'event', label: 'Event' },
          { key: 'source', label: 'Source' },
          { key: 'created_at', label: 'Created' }
        ]
      }
    ]
  },
  {
    id: 'reports',
    route: 'reports.html',
    label: 'Reports',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'Report generation and management.',
    primary_action: 'Generate Report',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'workflows',
    route: 'workflows.html',
    label: 'Workflows',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Automation workflow definitions.',
    primary_action: 'Run Workflow',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'states',
        label: 'Run States',
        columns: [
          { key: 'module', label: 'Module' },
          { key: 'root', label: 'Target' },
          { key: 'status', label: 'Status' },
          { key: 'finished_at', label: 'Finished' }
        ]
      },
      {
        id: 'modules',
        label: 'Modules',
        columns: [
          { key: 'name', label: 'Module' }
        ]
      }
    ]
  },
  {
    id: 'tasks',
    route: 'tasks.html',
    label: 'Tasks',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Queue jobs, worker pool and pause/resume/cancel controls.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'workers',
    route: 'workers.html',
    label: 'Workers',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Worker pool management and status.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'schedule',
    route: 'schedule.html',
    label: 'Schedule',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Scheduled (cron) task definitions. Create schedules and run due jobs now.',
    primary_action: 'New Schedule',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'integrations',
    route: 'integrations.html',
    label: 'Integrations',
    nav: 'system',
    nav_label: 'System',
    description: 'Third-party integrations and webhooks.',
    primary_action: 'Add Integration',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'apikeys',
    route: 'apikeys.html',
    label: 'API Keys',
    nav: 'system',
    nav_label: 'System',
    description: 'Issue, scope, and revoke API keys.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'analytics',
    route: 'analytics.html',
    label: 'Analytics',
    nav: 'overview',
    nav_label: 'Dashboard',
    description: 'Program metrics, trends and exports.',
    primary_action: null,
    has_charts: true,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'users',
    route: 'users.html',
    label: 'Users',
    nav: 'system',
    nav_label: 'System',
    description: 'Manage local accounts, roles, passwords and access.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'fingerprints',
    route: 'fingerprints.html',
    label: 'Fingerprints',
    nav: 'recon',
    nav_label: 'Recon',
    description: 'Service and favicon fingerprint matches.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'services',
        label: 'Service Fingerprints',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'port', label: 'Port' },
          { key: 'protocol', label: 'Protocol' },
          { key: 'service', label: 'Service' },
          { key: 'version', label: 'Version' },
          { key: 'confidence', label: 'Confidence' }
        ]
      },
      {
        id: 'favicons',
        label: 'Favicon Fingerprints',
        columns: [
          { key: 'asset_value', label: 'Asset' },
          { key: 'url', label: 'URL' },
          { key: 'sha256', label: 'SHA256' },
          { key: 'size', label: 'Size' },
          { key: 'source', label: 'Source' }
        ]
      }
    ]
  },
  {
    id: 'active-confirm',
    route: 'active-confirm.html',
    label: 'Active Confirmation',
    nav: 'security',
    nav_label: 'Security',
    description: 'Actively confirm injection candidates with real payloads, differential and OOB markers.',
    primary_action: 'Run Active Confirmation',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'candidates',
        label: 'Confirmed Candidates',
        columns: [
          { key: 'id', label: 'ID' },
          { key: 'class', label: 'Class' },
          { key: 'status', label: 'Status' },
          { key: 'confidence', label: 'Confidence' },
          { key: 'location', label: 'Location' }
        ]
      }
    ]
  },
  {
    id: 'detection',
    route: 'detection.html',
    label: 'Detection',
    nav: 'security',
    nav_label: 'Security',
    description: 'Run injection, access-control, API and auth detection engines.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'attackpath',
    route: 'attackpath.html',
    label: 'Attack Paths',
    nav: 'security',
    nav_label: 'Security',
    description: 'Correlated exploitation chains across findings and candidates.',
    primary_action: null,
    has_charts: false,
    has_graph: true,
    metrics: [],
    subtabs: []
  },
  {
    id: 'pipeline',
    route: 'pipeline.html',
    label: 'Pipeline',
    nav: 'overview',
    nav_label: 'Dashboard',
    description: 'End-to-end bug-finding workflow, executed sequentially on the task queue.',
    primary_action: 'Run Full Pipeline',
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'validate',
    route: 'validate.html',
    label: 'Validation',
    nav: 'security',
    nav_label: 'Security',
    description: 'Validate candidate findings with the validation engine.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'quality',
    route: 'quality.html',
    label: 'Quality',
    nav: 'security',
    nav_label: 'Security',
    description: 'Security quality audit of program findings.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'claims',
    route: 'claims.html',
    label: 'Claims',
    nav: 'security',
    nav_label: 'Security',
    description: 'Prove control of dangling resources via canary verification.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'kb',
    route: 'kb.html',
    label: 'Knowledge Base',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'Search and add knowledge-base entries.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'settings',
    route: 'settings.html',
    label: 'Settings',
    nav: 'system',
    nav_label: 'System',
    description: 'Application settings and preferences.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'general',
        label: 'Scan Engine',
        columns: []
      },
      {
        id: 'limits',
        label: 'Rate Limiting & Retries',
        columns: []
      },
      {
        id: 'network',
        label: 'Network & Egress',
        columns: []
      },
      {
        id: 'discovery',
        label: 'Recon & Discovery',
        columns: []
      },
      {
        id: 'crawl',
        label: 'Crawling & JavaScript',
        columns: []
      },
      {
        id: 'email',
        label: 'Email Intelligence',
        columns: []
      },
      {
        id: 'webintel',
        label: 'Web Intelligence',
        columns: []
      },
      {
        id: 'verification',
        label: 'Verification & Accuracy',
        columns: []
      },
      {
        id: 'cloud',
        label: 'Cloud Providers',
        columns: []
      },
      {
        id: 'apikeys',
        label: 'API Keys & Providers',
        columns: []
      },
      {
        id: 'storage',
        label: 'Storage & Platform',
        columns: []
      }
    ]
  },
  {
    id: 'scope-tester',
    route: 'scope-tester.html',
    label: 'Scope Tester',
    nav: 'target',
    nav_label: 'Target',
    description: 'Explain in/out-of-scope verdicts rule by rule.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'apiexplorer',
    route: 'apiexplorer.html',
    label: 'API Explorer',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Browse and call the live server route table.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'screenshots',
    route: 'screenshots.html',
    label: 'Screenshots',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Browser automation screenshot gallery.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'dedupe',
    route: 'dedupe.html',
    label: 'Dedupe',
    nav: 'findings',
    nav_label: 'Findings',
    description: 'Group duplicate findings and merge into a keeper.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'jobs',
    route: 'jobs.html',
    label: 'Job Inspector',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Task queue inspector with retry and cancel.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'console',
    route: 'console.html',
    label: 'Console',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Typed-command console over the real engines.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'runstore',
    route: 'runstore.html',
    label: 'Run Store',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Persistent operator run history and resume state.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'catalog',
    route: 'catalog.html',
    label: 'Module Catalog',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Workflow modules, security checks and presets.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'reference',
    route: 'reference.html',
    label: 'CLI Reference',
    nav: 'automation',
    nav_label: 'Automation',
    description: 'Generated reference for every CLI command.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'account',
    route: 'account.html',
    label: 'Account & Security',
    nav: 'system',
    nav_label: 'System',
    description: 'Profile, password, 2FA, sessions and login history.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'updater',
    route: 'updater.html',
    label: 'Updater',
    nav: 'system',
    nav_label: 'System',
    description: 'Check, download, install and roll back releases.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'backup',
    route: 'backup.html',
    label: 'Backup & Database',
    nav: 'system',
    nav_label: 'System',
    description: 'Database health, verified backups and config history.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'tools',
    route: 'tools.html',
    label: 'Tools',
    nav: 'system',
    nav_label: 'System',
    description: 'Proxy tester, wordlist manager and webhook tester.',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      { id: 'proxy', label: 'Proxy Tester', columns: [] },
      { id: 'wordlists', label: 'Wordlists', columns: [] },
      { id: 'webhook', label: 'Webhook Tester', columns: [] }
    ]
  },
  {
    id: 'engines',
    route: 'engines.html',
    label: 'Engines',
    nav: 'system',
    nav_label: 'System',
    description: 'Install, update, validate and manage external security engines (Subfinder, ZAP, ...).',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: [
      {
        id: 'engines',
        label: 'Engine Management',
        columns: [
          { key: 'engine_id', label: 'Engine' },
          { key: 'name', label: 'Name' },
          { key: 'vendor', label: 'Vendor' },
          { key: 'type', label: 'Type' },
          { key: 'installed', label: 'Installed' },
          { key: 'validated', label: 'Validated' },
          { key: 'version', label: 'Version' },
          { key: 'platform', label: 'Platform' },
          { key: 'architecture', label: 'Architecture' },
          { key: 'path', label: 'Binary Path' }
        ]
      }
    ]
  },
  {
    id: 'naabu',
    route: 'naabu.html',
    label: 'Naabu',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Port scanning via Naabu engine (reserved).',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'katana',
    route: 'katana.html',
    label: 'Katana',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Web crawling via Katana engine (reserved).',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'nuclei',
    route: 'nuclei.html',
    label: 'Nuclei',
    nav: 'security',
    nav_label: 'Security',
    description: 'Vulnerability scanning via Nuclei engine (reserved).',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  },
  {
    id: 'ffuf',
    route: 'ffuf.html',
    label: 'ffuf',
    nav: 'surface',
    nav_label: 'Attack Surface',
    description: 'Content discovery via ffuf engine (reserved).',
    primary_action: null,
    has_charts: false,
    has_graph: false,
    metrics: [],
    subtabs: []
  }
]

export function getModule(id: string): Module | undefined {
  return modules.find(m => m.id === id)
}

export function getModulesForNav(navId: string): Module[] {
  const nav = navigation.find(n => n.id === navId)
  if (!nav) return []
  return nav.modules.map(m => getModule(m.id)!).filter(Boolean)
}