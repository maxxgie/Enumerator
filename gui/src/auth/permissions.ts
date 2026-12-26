// UI-side RBAC mirroring the backend (scanner/platform/auth/auth.py ROLES).
// Used to gate tabs/subtabs in the desktop UI so authentication/authorization
// is enforced on the client as well as the server.

export const ROLE_PERMISSIONS: Record<string, string[]> = {
  admin: ['*'],
  operator: ['scan:run', 'scan:read', 'report:read'],
  viewer: ['scan:read', 'report:read']
}

export function rolePermissions(role: string | undefined | null): string[] {
  if (!role) return []
  return ROLE_PERMISSIONS[role] ?? []
}

export function hasPermission(role: string | undefined | null, permission: string): boolean {
  const grants = rolePermissions(role)
  return grants.includes('*') || grants.includes(permission)
}

// Default permission to view a top-level tab.
const TAB_PERMISSIONS: Record<string, string> = {
  system: 'config:write'
}

// Per-module view permission overrides (most specific wins after subtabs).
const MODULE_PERMISSIONS: Record<string, string> = {
  apikeys: 'config:write',
  settings: 'config:write',
  integrations: 'config:write',
  users: 'config:write',
  updater: 'config:write',
  backup: 'config:write',
  tools: 'config:write',
  engines: 'scan:run',
  apiexplorer: 'config:write',
  // Self-service / read-only inspector screens: any signed-in role may view;
  // mutating actions still enforce scan:run / config:write on the server.
  account: 'scan:read',
  console: 'scan:run',
  jobs: 'scan:read',
  dedupe: 'scan:read',
  'scope-tester': 'scan:read',
  runstore: 'scan:read',
  catalog: 'scan:read',
  reference: 'scan:read',
  screenshots: 'scan:read',
  intelligence: 'scan:read',
  'auth-deep': 'scan:read',
  'browser-runs': 'scan:read',
  'http-obs': 'scan:read',
  'workflow-builder': 'scan:run',
  audit: 'scan:read',
  health: 'scan:read',
  providers: 'scan:read'
}

// Per-subtab permission overrides, keyed "module/subtab".
const SUBTAB_PERMISSIONS: Record<string, string> = {
  'reports/reports': 'report:read'
}

// Resolve the permission required to view a location. Specificity:
// subtab > module > tab > default (scan:read).
export function requiredPermission(
  mainTabId: string | undefined,
  moduleId: string | undefined,
  subtabId?: string | null
): string {
  if (subtabId && moduleId) {
    const p = SUBTAB_PERMISSIONS[`${moduleId}/${subtabId}`]
    if (p) return p
  }
  if (moduleId) {
    const p = MODULE_PERMISSIONS[moduleId]
    if (p) return p
  }
  if (mainTabId) {
    const p = TAB_PERMISSIONS[mainTabId]
    if (p) return p
  }
  return 'scan:read'
}

// Convenience: can a role view this location?
export function canAccess(
  role: string | undefined | null,
  mainTabId: string | undefined,
  moduleId: string | undefined,
  subtabId?: string | null
): boolean {
  return hasPermission(role, requiredPermission(mainTabId, moduleId, subtabId))
}

// Human-readable label for a permission, for access-denied messages.
export function permissionLabel(permission: string): string {
  switch (permission) {
    case 'config:write': return 'configuration access (admin)'
    case 'scan:run': return 'run/scan permission (operator or admin)'
    case 'report:read': return 'report access'
    case 'scan:read': return 'read access'
    default: return permission
  }
}