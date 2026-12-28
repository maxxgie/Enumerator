import { describe, it, expect } from 'vitest'
import {
  RUN_KIND_TO_CAP,
  _RUN_KIND_TO_CAP,
  RUN_KIND_TO_CAPABILITY,
  RUN_KIND_TO_CAPABILITY_MAP,
  capForRunKind,
} from '../utils/reconRunKindMap'

describe('run kind mapping', () => {
  it('maps subfinder to passive-subdomain-discovery', () => {
    expect(RUN_KIND_TO_CAP).toEqual({ subfinder: 'passive-subdomain-discovery' })
  })

  it('aliases are the same object', () => {
    expect(_RUN_KIND_TO_CAP).toBe(RUN_KIND_TO_CAP)
    expect(RUN_KIND_TO_CAPABILITY).toBe(RUN_KIND_TO_CAP)
    expect(RUN_KIND_TO_CAPABILITY_MAP).toBe(RUN_KIND_TO_CAP)
  })

  it('capForRunKind maps and passes through', () => {
    expect(capForRunKind('subfinder')).toBe('passive-subdomain-discovery')
    expect(capForRunKind('dns-enumeration')).toBe('dns-enumeration')
  })
})