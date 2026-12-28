export const RUN_KIND_TO_CAP: Record<string, string> = {
  'subfinder': 'passive-subdomain-discovery',
}

export const _RUN_KIND_TO_CAP = RUN_KIND_TO_CAP
export const RUN_KIND_TO_CAPABILITY = RUN_KIND_TO_CAP
export const RUN_KIND_TO_CAPABILITY_MAP = RUN_KIND_TO_CAP

export const capForRunKind = (kind: string) => RUN_KIND_TO_CAP[kind] || kind