import {
  WORKSPACE_SECTIONS, itemAlive, itemCloud, itemFrameworks, itemHaystack, itemIpVersion,
  itemIssuer, itemRecordType, itemServer, itemStatusCode, itemTechnologies,
  type ReconItem, type SectionDef,
} from './reconWorkspaceModel'

export type NavSpecial = 'overview' | 'analytics' | 'timeline' | 'history' | 'feed' | 'correlation' | 'all'

export interface NavLeaf {
  id: string
  title: string
  subtitle?: string
  sectionIds?: string[]
  match?: (item: ReconItem) => boolean
  capabilityIds?: string[]
  special?: NavSpecial
}

export interface NavGroup {
  id: string
  title: string
  leaves: NavLeaf[]
}

export interface NavTab {
  id: string
  title: string
  subtitle: string
  groups: NavGroup[]
}

const md = (item: ReconItem): Record<string, any> => item.metadata || {}

const has = (value: any): boolean => {
  if (value == null) return false
  if (Array.isArray(value)) return value.length > 0
  if (typeof value === 'object') return Object.keys(value).length > 0
  return String(value).trim() !== ''
}

const hasMeta = (...keys: string[]) => (item: ReconItem) => keys.some(k => has(md(item)[k]))
const hasBlob = (re: RegExp) => (item: ReconItem) => re.test(itemHaystack(item))
const isType = (...types: string[]) => (item: ReconItem) => types.includes(item.type)
const dnsRec = (type: string) => (item: ReconItem) => itemRecordType(item) === type
const ipVer = (v: string) => (item: ReconItem) => itemIpVersion(item) === v
const hasStatus = (item: ReconItem) => itemStatusCode(item) !== ''

const leaf = (
  id: string,
  title: string,
  sectionIds: string[],
  match?: (item: ReconItem) => boolean,
  capabilityIds?: string[],
  subtitle?: string,
): NavLeaf => ({ id, title, sectionIds, match, capabilityIds, subtitle })

export const RECON_TABS: NavTab[] = [
  {
    id: 'overview',
    title: 'Recon Intelligence Overview',
    subtitle: 'Unified overview, analytics, timeline, execution history and feed.',
    groups: [
      {
        id: 'overview',
        title: 'Overview',
        leaves: [
          { id: 'overview-dashboard', title: 'Recon Dashboard', special: 'overview' },
          { id: 'all-assets', title: 'All Assets', special: 'all' },
          { id: 'recon-dashboard', title: 'Recon Dashboard', special: 'overview' },
          { id: 'asset-relationships', title: 'Asset Relationships', special: 'correlation' },
          { id: 'infrastructure-graphs', title: 'Infrastructure Graphs', special: 'correlation' },
          { id: 'asset-links', title: 'Asset Linking', sectionIds: ['attack-surface'], capabilityIds: ['service-discovery', 'application-mapping'] },
          { id: 'domain-mapping', title: 'Domain Mapping', sectionIds: ['asset-discovery', 'dns-intelligence', 'domain-metadata'], match: (item) => item.type === 'domain' || item.type === 'subdomain' || item.type === 'hostname' },
          { id: 'ip-mapping', title: 'IP Mapping', sectionIds: ['net-ip-discovery', 'network-discovery'], match: (item) => item.type === 'ip' || item.type === 'cidr' || item.type === 'netblock' },
          { id: 'technology-mapping', title: 'Technology Mapping', sectionIds: ['technology-intelligence'], match: (item) => item.type === 'technology' },
          { id: 'data-normalization', title: 'Data Normalization', sectionIds: ['asset-discovery', 'attack-surface'], capabilityIds: ['service-discovery'] },
          { id: 'duplicate-detection', title: 'Duplicate Detection', sectionIds: ['asset-discovery', 'attack-surface'], capabilityIds: ['service-discovery'] },
          { id: 'confidence-tracking', title: 'Confidence Tracking', sectionIds: ['asset-discovery', 'attack-surface', 'external-intelligence'], match: (item) => (item.metadata || {}).confidence != null, capabilityIds: ['service-discovery'] },
        ],
      },
      {
        id: 'analytics',
        title: 'Analytics',
        leaves: [
          { id: 'recon-analytics', title: 'Recon Analytics', special: 'analytics' },
        ],
      },
      {
        id: 'operations',
        title: 'Operations',
        leaves: [
          { id: 'recon-timeline', title: 'Recon Timeline', special: 'timeline' },
          { id: 'execution-history', title: 'Execution History', special: 'history' },
          { id: 'feed-results', title: 'Feed Results', special: 'feed' },
        ],
      },
    ],
  },
  {
    id: 'phase-2-passive-discovery',
    title: 'Passive Discovery',
    subtitle: 'Discover every publicly known asset without interacting directly with the target.',
    groups: [
      {
        id: 'passive-discovery',
        title: 'Passive Discovery',
        leaves: [
          leaf('passive-subdomain-discovery', 'Passive Subdomain Discovery', ['asset-discovery'], isType('subdomain', 'domain', 'hostname'), ['passive-subdomain-discovery']),
          leaf('certificate-transparency-discovery', 'Certificate Transparency Discovery', ['certificate-intelligence'], undefined, ['certificate-intelligence']),
          leaf('search-engine-discovery', 'Search Engine Discovery', ['osint-intelligence', 'external-intelligence']),
          leaf('osint-sources', 'OSINT Sources', ['osint-intelligence']),
          leaf('api-sources', 'API Sources', ['external-intelligence']),
        ],
      },
      {
        id: 'osint',
        title: 'OSINT & Public Info',
        leaves: [
          leaf('public-information', 'Public Information', ['osint-intelligence']),
          leaf('search-intelligence', 'Search Intelligence', ['osint-intelligence', 'external-intelligence'], hasBlob(/search|google|bing|duckduckgo|shodan|censys|fofa/i)),
          leaf('documents', 'Documents', ['osint-intelligence'], (item) => hasBlob(/\.(pdf|docx?|xlsx?|pptx?|txt|csv)(\?|$)/i)(item) || hasMeta('document')(item)),
          leaf('osint-metadata', 'Metadata', ['osint-intelligence'], hasMeta('osint', 'metadata', 'author', 'created_by')),
          leaf('public-profiles', 'Public Profiles', ['osint-intelligence'], (item) => hasBlob(/linkedin|twitter|facebook|instagram|github|social|profile/i)(item) || hasMeta('social', 'profile')(item)),
          leaf('code-intelligence', 'Code Intelligence', ['source-code-intelligence'], hasBlob(/github|gitlab|bitbucket|code|repository|commit/i)),
        ],
      },
      {
        id: 'historical-discovery',
        title: 'Historical Discovery',
        leaves: [
          leaf('historical-subdomains', 'Historical Subdomains', ['historical-intelligence'], isType('subdomain', 'domain', 'hostname'), ['historical-data']),
          leaf('historical-domains', 'Historical Domains', ['historical-intelligence'], isType('domain', 'subdomain', 'hostname')),
          leaf('first-seen', 'First Seen', ['historical-intelligence'], (item) => has(item.first_seen), ['historical-data']),
          leaf('last-seen', 'Last Seen', ['historical-intelligence'], (item) => has(item.last_seen), ['historical-data']),
        ],
      },
      {
        id: 'certificate-passive',
        title: 'Certificates (CT)',
        leaves: [
          leaf('certificate-discovery', 'Certificate Discovery', ['net-certificate-enumeration', 'certificate-intelligence'], undefined, ['certificate-intelligence', 'certificate-enumeration']),
          leaf('certificate-transparency', 'Certificate Transparency', ['certificate-intelligence'], hasBlob(/transparency|ct log|crtsh|crt\.sh/i), ['certificate-intelligence']),
          leaf('issuers', 'Issuers', ['certificate-intelligence'], (item) => itemIssuer(item) !== ''),
          leaf('sans', 'SANs', ['certificate-intelligence'], hasMeta('sans', 'san')),
          leaf('validity', 'Validity', ['certificate-intelligence'], hasMeta('not_after', 'not_before', 'expiration', 'validity')),
          leaf('certificate-history', 'Certificate History', ['historical-intelligence', 'certificate-intelligence'], hasMeta('historical', 'issuer', 'sans')),
        ],
      },
    ],
  },
  {
    id: 'phase-3-dns-validation',
    title: 'DNS Validation',
    subtitle: 'Verify that discovered hostnames actually exist.',
    groups: [
      {
        id: 'dns-records',
        title: 'DNS Records',
        leaves: [
          leaf('dns-record-a', 'A', ['dns-intelligence'], dnsRec('A')),
          leaf('dns-record-aaaa', 'AAAA', ['dns-intelligence'], dnsRec('AAAA')),
          leaf('dns-record-cname', 'CNAME', ['dns-intelligence'], dnsRec('CNAME')),
          leaf('dns-record-mx', 'MX', ['dns-intelligence'], dnsRec('MX')),
          leaf('dns-record-txt', 'TXT', ['dns-intelligence'], dnsRec('TXT')),
          leaf('dns-record-ns', 'NS', ['dns-intelligence'], dnsRec('NS')),
          leaf('dns-record-soa', 'SOA', ['dns-intelligence'], dnsRec('SOA')),
          leaf('dns-record-srv', 'SRV', ['dns-intelligence'], dnsRec('SRV')),
          leaf('dns-record-caa', 'CAA', ['dns-intelligence'], dnsRec('CAA')),
        ],
      },
      {
        id: 'resolution',
        title: 'Resolution',
        leaves: [
          leaf('dns-resolution', 'DNS Resolution', ['dns-intelligence'], undefined, ['dns-resolution']),
          leaf('resolver-validation', 'Resolver Validation', ['dns-intelligence'], hasMeta('resolver', 'nameservers', 'ttl'), ['dns-resolution']),
          leaf('wildcard-detection', 'Wildcard Detection', ['dns-intelligence'], hasBlob(/wildcard|wild card/i), ['dns-resolution']),
          leaf('resolved-hosts', 'Resolved Hosts', ['dns-intelligence'], (item) => itemAlive(item) === 'alive', ['dns-resolution']),
          leaf('failed-resolution', 'Failed Resolution', ['dns-intelligence', 'net-live-hosts'], (item) => itemAlive(item) === 'dead', ['dns-resolution']),
          leaf('resolution-analysis', 'Resolution Analysis', ['dns-intelligence', 'domain-metadata'], undefined, ['dns-resolution']),
        ],
      },
      {
        id: 'reverse-dns',
        title: 'Reverse DNS',
        leaves: [
          leaf('reverse-dns', 'Reverse DNS', ['net-reverse-dns']),
        ],
      },
      {
        id: 'tls',
        title: 'TLS',
        leaves: [
          leaf('tls-information', 'TLS Information', ['net-tls'], undefined, ['tls-analysis']),
        ],
      },
    ],
  },
  {
    id: 'phase-4-dns-intelligence',
    title: 'DNS Intelligence',
    subtitle: 'Understand how the DNS infrastructure is built.',
    groups: [
      {
        id: 'dns-analysis',
        title: 'DNS Analysis',
        leaves: [
          leaf('dns-providers', 'DNS Providers', ['dns-intelligence', 'domain-metadata'], hasMeta('nameservers', 'provider', 'dns_provider'), ['domain-intelligence']),
          leaf('nameservers', 'Nameservers', ['dns-intelligence', 'domain-metadata'], hasMeta('nameservers', 'ns'), ['dns-enumeration']),
          leaf('dns-history', 'DNS History', ['historical-intelligence', 'dns-intelligence'], hasMeta('historical', 'record_type', 'ips', 'nameservers'), ['historical-data']),
          leaf('historical-dns', 'Historical DNS', ['historical-intelligence'], (item) => hasMeta('record_type', 'ips', 'dns_record')(item) || hasBlob(/\bdns\b|record/i)(item)),
        ],
      },
      {
        id: 'domain-metadata',
        title: 'Domain Metadata',
        leaves: [
          leaf('parent-domain-mapping', 'Parent Domain Mapping', ['domain-metadata', 'dns-intelligence'], hasMeta('registrar', 'nameservers', 'organization', 'asn', 'expiration_date'), ['domain-intelligence']),
          leaf('subdomain-hierarchy', 'Subdomain Hierarchy', ['asset-discovery'], isType('subdomain', 'domain', 'hostname')),
        ],
      },
      {
        id: 'email-intelligence',
        title: 'Email Intelligence',
        leaves: [
          leaf('email-discovery', 'Email Discovery', ['email-intelligence'], (item) => item.type === 'email' || hasMeta('email')(item)),
          leaf('mail-infrastructure', 'Mail Infrastructure', ['email-intelligence', 'dns-intelligence'], hasMeta('mx', 'email_infrastructure', 'mail', 'record_type')),
          leaf('email-mx', 'MX', ['email-intelligence', 'dns-intelligence'], (item) => dnsRec('MX')(item) || hasMeta('mx')(item)),
          leaf('email-spf', 'SPF', ['email-intelligence', 'dns-intelligence'], (item) => hasMeta('spf')(item) || hasBlob(/\bspf\b|v=spf1/i)(item)),
          leaf('email-dkim', 'DKIM', ['email-intelligence', 'dns-intelligence'], (item) => hasMeta('dkim')(item) || hasBlob(/dkim/i)(item)),
          leaf('email-dmarc', 'DMARC', ['email-intelligence', 'dns-intelligence'], (item) => hasMeta('dmarc')(item) || hasBlob(/dmarc/i)(item)),
          leaf('historical-emails', 'Historical Emails', ['historical-intelligence', 'email-intelligence'], hasMeta('historical', 'email')),
        ],
      },
    ],
  },
  {
    id: 'phase-5-active-discovery',
    title: 'Active Discovery',
    subtitle: 'Discover assets not visible in public datasets.',
    groups: [
      {
        id: 'active-discovery',
        title: 'Active Discovery',
        leaves: [
          leaf('active-subdomain-discovery', 'Active Subdomain Discovery', ['asset-discovery'], isType('subdomain', 'domain', 'hostname'), ['active-subdomain-discovery']),
          leaf('brute-force-discovery', 'Brute Force Discovery', ['asset-discovery'], isType('subdomain', 'hostname'), ['active-subdomain-discovery']),
          leaf('recursive-discovery', 'Recursive Discovery', ['asset-discovery'], isType('subdomain', 'domain', 'hostname'), ['active-subdomain-discovery']),
        ],
      },
      {
        id: 'validation',
        title: 'Validation',
        leaves: [
          leaf('alive-hosts', 'Alive Hosts', ['net-live-hosts']),
          leaf('response-detection', 'Response Detection', ['net-response-analysis']),
          leaf('http-availability', 'HTTP Availability', ['net-http-enumeration']),
          leaf('asset-status', 'Asset Status', ['asset-discovery', 'net-statistics']),
          leaf('asset-linking', 'Asset Linking', ['attack-surface'], undefined, ['service-discovery', 'application-mapping']),
        ],
      },
    ],
  },
  {
    id: 'phase-6-expansion',
    title: 'Subdomain Expansion',
    subtitle: 'Predict additional hostnames based on discovered naming conventions.',
    groups: [
      {
        id: 'permutation',
        title: 'Permutation Discovery',
        leaves: [
          leaf('permutation-discovery', 'Permutation Discovery', ['asset-discovery'], isType('subdomain', 'domain', 'hostname'), ['active-subdomain-discovery']),
          leaf('environment-prefixes', 'Environment Prefixes', ['asset-discovery'], hasBlob(/dev|test|staging|prod|qa|uat/i), ['active-subdomain-discovery']),
          leaf('product-names', 'Product Names', ['asset-discovery'], hasBlob(/api|admin|app|web|portal/i), ['active-subdomain-discovery']),
          leaf('team-names', 'Team Names', ['asset-discovery'], hasBlob(/team|eng|ops|sec/i), ['active-subdomain-discovery']),
          leaf('regions', 'Regions', ['asset-discovery'], hasBlob(/us|eu|asia|east|west|north|south/i), ['active-subdomain-discovery']),
          leaf('numbers', 'Numbers', ['asset-discovery'], hasBlob(/\d/), ['active-subdomain-discovery']),
          leaf('development-variants', 'Development Variants', ['asset-discovery'], hasBlob(/dev|old|legacy|beta|alpha/i), ['active-subdomain-discovery']),
        ],
      },
    ],
  },
  {
    id: 'phase-7-network-infrastructure',
    title: 'Network Infrastructure',
    subtitle: 'Understand where the assets are hosted.',
    groups: [
      {
        id: 'host-discovery',
        title: 'Host Discovery',
        leaves: [
          leaf('live-hosts', 'Live Hosts', ['net-live-hosts']),
          leaf('host-detection', 'Host Detection', ['network-discovery', 'net-ip-discovery']),
          leaf('discovery-sources', 'Discovery Sources', ['net-statistics', 'attack-surface']),
        ],
      },
      {
        id: 'ip-intelligence',
        title: 'IP Intelligence',
        leaves: [
          leaf('ipv4', 'IPv4', ['net-ip-discovery'], ipVer('ipv4')),
          leaf('ipv6', 'IPv6', ['net-ip-discovery'], ipVer('ipv6')),
          leaf('cidrs', 'CIDRs', ['net-ip-discovery'], (item) => item.type === 'cidr' || hasBlob(/\b\d{1,3}(\.\d{1,3}){3}\/\d{1,2}\b/)(item)),
          leaf('netblocks', 'Netblocks', ['net-ip-discovery'], (item) => item.type === 'netblock' || hasMeta('netblock', 'cidr', 'as_range')(item)),
        ],
      },
      {
        id: 'infrastructure',
        title: 'Infrastructure',
        leaves: [
          leaf('hosting-intelligence', 'Hosting Intelligence', ['infrastructure-intelligence', 'net-infrastructure'], hasMeta('hosting', 'provider', 'cloud', 'org', 'organization')),
          leaf('asn-intelligence', 'ASN Intelligence', ['infrastructure-intelligence', 'net-infrastructure'], (item) => item.type === 'asn' || hasMeta('asn')(item)),
          leaf('network-ownership', 'Network Ownership', ['infrastructure-intelligence', 'net-infrastructure'], hasMeta('org', 'organization', 'owner', 'ownership')),
          leaf('providers', 'Providers', ['infrastructure-intelligence', 'net-infrastructure'], (item) => itemCloud(item) !== '' || hasMeta('provider', 'org', 'organization')(item)),
          leaf('data-centers', 'Data Centers', ['infrastructure-intelligence', 'net-infrastructure'], hasMeta('datacenter', 'data_center', 'facility', 'region')),
          leaf('geolocation', 'Geolocation', ['infrastructure-intelligence', 'net-infrastructure'], hasMeta('geo', 'country', 'city', 'region', 'latitude', 'longitude')),
          leaf('historical-infrastructure', 'Historical Infrastructure', ['historical-intelligence', 'net-historical'], hasMeta('asn', 'provider', 'org', 'organization', 'ip', 'hosting')),
        ],
      },
      {
        id: 'cloud',
        title: 'Cloud',
        leaves: [
          leaf('cloud-providers', 'Cloud Providers', ['cloud-intelligence'], (item) => itemCloud(item) !== '' || hasMeta('cloud', 'provider')(item)),
          leaf('cloud-assets', 'Cloud Assets', ['cloud-intelligence']),
          leaf('storage', 'Storage', ['cloud-intelligence'], (item) => /bucket|storage|s3|blob|gcs|firebase/i.test(item.type + ' ' + itemHaystack(item))),
          leaf('containers', 'Containers', ['cloud-intelligence', 'technology-intelligence', 'source-code-intelligence'], hasBlob(/docker|kubernetes|k8s|container|podman|ecs|eks|gke|aks/i)),
          leaf('cloud-metadata', 'Cloud Metadata', ['cloud-intelligence'], hasMeta('metadata', 'region', 'account', 'instance', 'metadata_url')),
          leaf('cloud-relationships', 'Cloud Relationships', ['cloud-intelligence', 'attack-surface'], hasMeta('cloud', 'provider', 'parent', 'related', 'host')),
        ],
      },
    ],
  },
  {
    id: 'phase-8-live-hosts',
    title: 'Live Hosts & Services',
    subtitle: 'Determine which assets are reachable and what network services they expose.',
    groups: [
      {
        id: 'port-discovery',
        title: 'Port Discovery',
        leaves: [
          leaf('tcp-ports', 'TCP Ports', ['net-port-discovery'], (item) => !/udp/i.test(String((item.metadata || {}).protocol || ''))),
          leaf('udp-ports', 'UDP Ports', ['net-port-discovery'], (item) => /udp/i.test(String((item.metadata || {}).protocol || '') + ' ' + item.value)),
          leaf('port-states', 'Port States', ['net-port-discovery']),
        ],
      },
      {
        id: 'services',
        title: 'Services',
        leaves: [
          leaf('service-detection', 'Service Detection', ['net-service-discovery']),
          leaf('versions', 'Versions', ['net-service-discovery'], hasMeta('product_version', 'version', 'banner')),
          leaf('banners', 'Banners', ['net-banner-grabbing']),
          leaf('protocols', 'Protocols', ['net-protocol-analysis']),
          leaf('historical-services', 'Historical Services', ['historical-intelligence', 'net-historical'], (item) => item.type === 'service' || hasMeta('port', 'ports', 'services', 'service')(item)),
        ],
      },
      {
        id: 'network-protocols',
        title: 'Network Protocols',
        leaves: [
          leaf('protocol-ssh', 'SSH', ['net-service-enumeration'], hasBlob(/\bssh\b|port\s*22\b/i)),
          leaf('protocol-ftp', 'FTP', ['net-service-enumeration'], hasBlob(/\bftp\b|port\s*21\b/i)),
          leaf('protocol-smb', 'SMB', ['net-service-enumeration'], hasBlob(/\bsmb\b|\bcifs\b|port\s*445\b/i)),
          leaf('protocol-snmp', 'SNMP', ['net-service-enumeration'], hasBlob(/\bsnmp\b|port\s*161\b/i)),
          leaf('protocol-ldap', 'LDAP', ['net-service-enumeration'], hasBlob(/\bldap\b|port\s*389\b/i)),
          leaf('protocol-rdp', 'RDP', ['net-service-enumeration'], hasBlob(/\brdp\b|port\s*3389\b/i)),
          leaf('protocol-databases', 'Databases', ['net-service-enumeration'], hasBlob(/\bmysql\b|\bpostgres|\bmssql\b|\boracle\b|\bredis\b|\bmongodb\b|\bdb2\b/i)),
        ],
      },
      {
        id: 'mapping',
        title: 'Mapping',
        leaves: [
          leaf('routing', 'Routing', ['net-routing']),
          leaf('traceroute', 'Traceroute', ['net-routing']),
          leaf('topology', 'Topology', ['net-topology']),
        ],
      },
    ],
  },
  {
    id: 'phase-9-web-services',
    title: 'Web Services',
    subtitle: 'Determine which services actually host web applications.',
    groups: [
      {
        id: 'http-discovery',
        title: 'HTTP Discovery',
        leaves: [
          leaf('http-https-probing', 'HTTP/HTTPS Probing', ['net-http-enumeration']),
          leaf('status-codes', 'Status Codes', ['net-http-enumeration'], hasStatus),
          leaf('titles', 'Titles', ['net-http-enumeration'], hasMeta('title')),
          leaf('headers', 'Headers', ['net-http-enumeration'], hasMeta('headers')),
          leaf('redirects', 'Redirects', ['net-http-enumeration', 'web-discovery'], hasBlob(/redirect|location/i)),
          leaf('server-information', 'Server Information', ['net-http-enumeration'], (item) => itemServer(item) !== ''),
        ],
      },
      {
        id: 'visual-collection',
        title: 'Visual Collection',
        leaves: [
          leaf('screenshot-collection', 'Screenshot Collection', ['visual-recon', 'net-screenshots'], undefined, ['screenshot-collection']),
          leaf('page-identification', 'Page Identification', ['visual-recon', 'attack-surface'], hasMeta('title', 'classification', 'page_type')),
          leaf('visual-similarity', 'Visual Similarity', ['visual-recon'], hasMeta('phash', 'similarity', 'cluster', 'visual_hash')),
          leaf('asset-visualization', 'Asset Visualization', ['attack-surface'], undefined, ['application-mapping']),
          leaf('screenshot-history', 'Screenshot History', ['visual-recon', 'historical-intelligence'], hasMeta('historical', 'screenshot')),
          leaf('page-classification', 'Page Classification', ['visual-recon', 'attack-surface'], hasMeta('title', 'classification', 'page_type')),
          leaf('screenshots', 'Screenshots', ['visual-recon']),
        ],
      },
    ],
  },
  {
    id: 'phase-10-technology-fingerprinting',
    title: 'Technology Fingerprinting',
    subtitle: 'Identify the technologies powering each web application.',
    groups: [
      {
        id: 'web-technologies',
        title: 'Web Technologies',
        leaves: [
          leaf('frameworks', 'Frameworks', ['technology-intelligence'], (item) => itemFrameworks(item).length > 0 || hasBlob(/framework|react|vue|angular|django|laravel|rails|express/i)(item)),
          leaf('cms', 'CMS', ['technology-intelligence'], hasBlob(/wordpress|drupal|joomla|magento|shopify|wix|typo3|cms\b/i)),
          leaf('servers', 'Servers', ['technology-intelligence'], (item) => itemServer(item) !== '' || hasBlob(/nginx|apache|iis|lighttpd|caddy|tomcat/i)(item)),
          leaf('languages', 'Languages', ['technology-intelligence'], hasBlob(/php|python|ruby|java|node|\.net|go\b|perl|asp/i)),
        ],
      },
      {
        id: 'application-stack',
        title: 'Application Stack',
        leaves: [
          leaf('libraries', 'Libraries', ['technology-intelligence'], hasBlob(/jquery|bootstrap|react|vue|lodash|moment|modernizr|library/i)),
          leaf('stack-databases', 'Databases', ['technology-intelligence', 'net-service-enumeration'], hasBlob(/mysql|postgres|mssql|oracle|redis|mongodb|sqlite|database/i)),
          leaf('runtime', 'Runtime', ['technology-intelligence'], hasBlob(/node|deno|bun|php-fpm|gunicorn|uwsgi|tomcat|runtime/i)),
          leaf('dependencies', 'Dependencies', ['source-code-intelligence', 'technology-intelligence'], hasMeta('dependencies', 'package', 'package_json', 'composer')),
        ],
      },
      {
        id: 'third-party',
        title: 'Third Party',
        leaves: [
          leaf('saas', 'SaaS', ['technology-intelligence', 'cloud-intelligence'], (item) => hasMeta('saas', 'provider', 'cloud')(item) || hasBlob(/saas|salesforce|hubspot|zendesk|intercom/i)(item)),
          leaf('analytics', 'Analytics', ['technology-intelligence'], hasBlob(/analytics|gtag|google-analytics|matomo|mixpanel|hotjar|segment/i)),
          leaf('external-services', 'External Services', ['external-intelligence', 'technology-intelligence']),
        ],
      },
      {
        id: 'fingerprinting',
        title: 'Fingerprinting',
        leaves: [
          leaf('web-fingerprinting', 'Web Fingerprinting', ['fingerprinting'], hasBlob(/header|favicon|title|server|wappalyzer|whatweb/i)),
          leaf('technology-fingerprinting', 'Technology Fingerprinting', ['fingerprinting', 'technology-intelligence'], (item) => item.type === 'technology' || itemTechnologies(item).length > 0),
          leaf('network-fingerprinting', 'Network Fingerprinting', ['net-fingerprints', 'net-os-detection']),
          leaf('tls-fingerprinting', 'TLS Fingerprinting', ['net-tls', 'fingerprinting'], (item) => item.type === 'tls' || item.type === 'certificate' || hasMeta('tls', 'cipher', 'issuer', 'sans')(item)),
          leaf('service-fingerprinting', 'Service Fingerprinting', ['net-service-discovery', 'fingerprinting'], (item) => item.type === 'service' || hasMeta('banner', 'product_version', 'protocol')(item)),
          leaf('product-identification', 'Product Identification', ['net-service-discovery', 'technology-intelligence'], hasMeta('product', 'product_version', 'technology', 'technologies')),
        ],
      },
    ],
  },
  {
    id: 'phase-11-content-discovery',
    title: 'Content Discovery',
    subtitle: 'Discover reachable content that is not linked from the main site.',
    groups: [
      {
        id: 'content-discovery',
        title: 'Content Discovery',
        leaves: [
          leaf('directories', 'Directories', ['web-discovery', 'asset-discovery'], hasBlob(/\/$|directory|dir\b/i)),
          leaf('files', 'Files', ['web-discovery', 'asset-discovery'], hasBlob(/\.(php|asp|aspx|jsp|html?|js|json|xml|txt|css|pdf|zip|tar|gz)(\?|$)/i)),
          leaf('backups', 'Backups', ['web-discovery', 'asset-discovery'], hasBlob(/backup|\.bak\b|\.old\b|~$|\.zip\b|\.tar\b|\.gz\b/i)),
          leaf('hidden-content', 'Hidden Content', ['web-discovery', 'asset-discovery', 'net-virtual-hosts'], hasBlob(/robots\.txt|sitemap|\.git\b|\.env\b|admin|hidden|secret/i)),
          leaf('resource-discovery', 'Resource Discovery', ['web-discovery'], isType('url', 'javascript', 'download', 'endpoint'), ['content-discovery']),
        ],
      },
    ],
  },
  {
    id: 'phase-12-crawling',
    title: 'Crawling & Links',
    subtitle: 'Understand the application structure.',
    groups: [
      {
        id: 'crawling',
        title: 'Crawling',
        leaves: [
          leaf('website-crawling', 'Website Crawling', ['web-discovery'], undefined, ['application-mapping']),
          leaf('recursive-crawling', 'Recursive Crawling', ['web-discovery'], undefined, ['application-mapping']),
          leaf('javascript-crawling', 'JavaScript Crawling', ['web-discovery'], (item) => item.type === 'javascript' || hasBlob(/\.js(\?|$)|javascript|script/i)(item), ['javascript-discovery']),
          leaf('link-discovery', 'Link Discovery', ['web-discovery'], isType('url', 'endpoint'), ['application-mapping']),
        ],
      },
      {
        id: 'url-discovery',
        title: 'URL Discovery',
        leaves: [
          leaf('live-urls', 'Live URLs', ['web-discovery'], isType('url', 'endpoint', 'api'), ['application-mapping']),
          leaf('historical-urls', 'Historical URLs', ['historical-intelligence'], hasBlob(/historical|wayback|gau/i), ['historical-data']),
          leaf('archived-urls', 'Archived URLs', ['historical-intelligence'], isType('historical_url', 'url'), ['historical-data']),
          leaf('parameters', 'Parameters', ['web-discovery'], isType('parameter'), ['parameter-discovery']),
          leaf('endpoints', 'Endpoints', ['web-discovery'], isType('endpoint', 'api'), ['api-discovery', 'application-mapping']),
          leaf('historical-web', 'Historical Web', ['historical-intelligence'], isType('historical_url', 'url', 'endpoint')),
        ],
      },
    ],
  },
  {
    id: 'phase-13-javascript',
    title: 'JavaScript Intelligence',
    subtitle: 'Extract information hidden in JavaScript.',
    groups: [
      {
        id: 'javascript',
        title: 'JavaScript',
        leaves: [
          leaf('javascript-analysis', 'JavaScript Analysis', ['web-discovery'], (item) => item.type === 'javascript' || hasBlob(/\.js/i)(item), ['javascript-discovery']),
        ],
      },
      {
        id: 'repository',
        title: 'Repository & Source',
        leaves: [
          leaf('repository-discovery', 'Repository Discovery', ['source-code-intelligence']),
          leaf('source-code', 'Source Code', ['source-code-intelligence'], (item) => hasMeta('source_code', 'repository', 'repo')(item) || hasBlob(/\.git\b|github|gitlab|bitbucket|source/i)(item)),
          leaf('commits', 'Commits', ['source-code-intelligence', 'historical-intelligence'], (item) => hasMeta('commit', 'commits')(item) || hasBlob(/commit|revision|changelog/i)(item)),
          leaf('repository-dependencies', 'Dependencies', ['source-code-intelligence'], hasBlob(/package\.json|package-lock|composer\.(json|lock)|requirements\.txt|gemfile|go\.mod|pom\.xml|dependencies/i)),
          leaf('configuration-files', 'Configuration Files', ['source-code-intelligence'], hasBlob(/dockerfile|\.ya?ml\b|\.env\b|config|\.ini\b|\.conf\b|\.toml\b|\.xml\b/i)),
          leaf('secrets-discovery', 'Secrets Discovery', ['source-code-intelligence'], hasBlob(/secret|api[_-]?key|token|password|credential|private key|\.pem\b|\.key\b/i)),
        ],
      },
    ],
  },
  {
    id: 'phase-14-api-discovery',
    title: 'API Discovery',
    subtitle: 'Map every exposed API.',
    groups: [
      {
        id: 'api-discovery',
        title: 'API Discovery',
        leaves: [
          leaf('rest-apis', 'REST APIs', ['web-discovery'], (item) => item.type === 'api' || hasBlob(/rest|api\/v\d|\/api\b/i)(item), ['api-discovery']),
          leaf('graphql', 'GraphQL', ['web-discovery'], hasBlob(/graphql/i), ['api-discovery']),
          leaf('swagger-openapi', 'Swagger/OpenAPI', ['web-discovery'], hasBlob(/swagger|openapi/i), ['api-discovery']),
          leaf('websockets', 'WebSockets', ['web-discovery'], hasBlob(/websocket|\bws:\/\/|\bwss:\/\//i), ['api-discovery']),
        ],
      },
    ],
  },
  {
    id: 'phase-15-parameters',
    title: 'Parameters',
    subtitle: 'Collect every possible user-controlled input.',
    groups: [
      {
        id: 'parameters',
        title: 'Parameter Discovery',
        leaves: [
          leaf('parameter-discovery', 'Parameter Discovery', ['web-discovery'], isType('parameter'), ['parameter-discovery']),
          leaf('parameter-mapping', 'Parameter Mapping', ['web-discovery'], isType('parameter', 'endpoint'), ['parameter-discovery']),
          leaf('endpoint-mapping', 'Endpoint Mapping', ['web-discovery'], isType('endpoint', 'api'), ['api-discovery', 'application-mapping']),
        ],
      },
    ],
  },
]

// Map each recon capability to the leaf where it should run.
const LEAF_EXTRA_CAPS: Record<string, string[]> = {
  'all-assets': ['asset-inventory'],
  'overview-dashboard': ['recon-statistics'],
  'execution-history': ['recon-history'],
  'passive-subdomain-discovery': ['passive-network-intelligence'],
  'certificate-discovery': ['certificate-enumeration'],
  'banners': ['banner-grabbing'],
  'traceroute': ['latency-analysis', 'routing-traceroute'],
  'protocol-ldap': ['ldap-enumeration'],
  'protocol-smb': ['smb-enumeration'],
  'protocol-snmp': ['snmp-enumeration'],
  'protocol-databases': ['database-enumeration', 'rpc-enumeration'],
  'protocol-rdp': ['remote-access-enumeration'],
  'cloud-assets': ['cloud-infrastructure'],
  'http-https-probing': ['http-service-enumeration'],
  'udp-ports': ['udp-port-discovery'],
  'versions': ['version-detection'],
  'protocols': ['protocol-detection'],
  'network-fingerprinting': ['os-detection'],
  'frameworks': ['technology-detection'],
  'hidden-content': ['vhost-discovery'],
  'asset-linking': ['authentication-surface', 'security-configuration'],
}

for (const tab of RECON_TABS) {
  for (const group of tab.groups) {
    for (const l of group.leaves) {
      const extra = LEAF_EXTRA_CAPS[l.id]
      if (!extra) continue
      const ids = l.capabilityIds || []
      for (const cid of extra) {
        if (!ids.includes(cid)) ids.push(cid)
      }
      l.capabilityIds = ids
    }
  }
}

export const FOCUS_ALIASES: Record<string, { tabId: string; groupId: string; leafId: string }> = {
  all: { tabId: 'overview', groupId: 'overview', leafId: 'overview-dashboard' },
  overview: { tabId: 'overview', groupId: 'overview', leafId: 'overview-dashboard' },
  analytics: { tabId: 'overview', groupId: 'analytics', leafId: 'recon-analytics' },
  timeline: { tabId: 'overview', groupId: 'operations', leafId: 'recon-timeline' },
  history: { tabId: 'overview', groupId: 'operations', leafId: 'execution-history' },
  feed: { tabId: 'overview', groupId: 'operations', leafId: 'feed-results' },
  correlation: { tabId: 'overview', groupId: 'overview', leafId: 'asset-relationships' },
}

export interface NavLocation {
  tabId: string
  groupId: string
  leafId: string
}

export function navTab(id: string): NavTab | undefined {
  return RECON_TABS.find(t => t.id === id)
}

export function navGroup(tab: NavTab | undefined, id: string): NavGroup | undefined {
  if (!tab) return undefined
  return tab.groups.find(g => g.id === id) || tab.groups[0]
}

export function navLeaf(group: NavGroup | undefined, id: string): NavLeaf | undefined {
  if (!group) return undefined
  return group.leaves.find(l => l.id === id) || group.leaves[0]
}

export function sectionById(id: string): SectionDef | undefined {
  return WORKSPACE_SECTIONS.find(s => s.id === id)
}

export function resolveNavLocation(focus?: string | null): NavLocation {
  const f = String(focus || '').trim()
  const alias = FOCUS_ALIASES[f]
  if (alias) return alias
  const tab = navTab(f)
  if (tab) {
    const group = tab.groups[0]
    return { tabId: tab.id, groupId: group.id, leafId: group.leaves[0].id }
  }
  for (const t of RECON_TABS) {
    for (const g of t.groups) {
      if (g.id === f) return { tabId: t.id, groupId: g.id, leafId: g.leaves[0].id }
      const l = g.leaves.find(x => x.id === f)
      if (l) return { tabId: t.id, groupId: g.id, leafId: l.id }
      const bySection = g.leaves.find(x => (x.sectionIds || []).includes(f))
      if (bySection) return { tabId: t.id, groupId: g.id, leafId: bySection.id }
    }
  }
  return FOCUS_ALIASES.overview
}

export function findNavByCapability(capId: string): NavLocation | null {
  for (const t of RECON_TABS) {
    for (const g of t.groups) {
      for (const l of g.leaves) {
        if ((l.capabilityIds || []).includes(capId)) {
          return { tabId: t.id, groupId: g.id, leafId: l.id }
        }
      }
    }
  }
  return null
}

export function leafCapabilityIds(l: NavLeaf): string[] {
  // Only the capabilities explicitly assigned to this leaf run here.
  // Section-level capabilities are inherited by every leaf in that section,
  // which surfaces run tags in phases where their data is not yet available.
  return [...(l.capabilityIds || [])]
}

export function leafItems(
  l: NavLeaf,
  filteredItems: ReconItem[],
  sectionFiltered: Record<string, ReconItem[]>,
): ReconItem[] {
  if (l.special) return []
  if (!l.sectionIds || !l.sectionIds.length) {
    return l.match ? filteredItems.filter(l.match) : filteredItems
  }
  const seen = new Set<string>()
  const out: ReconItem[] = []
  for (const sid of l.sectionIds) {
    const sec = sectionById(sid)
    if (!sec) continue
    const list = sectionFiltered[sid] || filteredItems.filter(sec.match)
    for (const item of list) {
      if (l.match && !l.match(item)) continue
      const key = `${item.type}:${item.value.toLowerCase()}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push(item)
    }
  }
  return out
}

export { RUN_KIND_TO_CAP, _RUN_KIND_TO_CAP, RUN_KIND_TO_CAPABILITY, RUN_KIND_TO_CAPABILITY_MAP, capForRunKind } from '../utils/reconRunKindMap'
