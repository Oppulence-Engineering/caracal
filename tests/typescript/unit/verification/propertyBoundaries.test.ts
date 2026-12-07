// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Seeded property-based and boundary-value tests across canonical JSON/idempotency digests, account assertions, zone policy predicates, and Rego validation.

import { describe, expect, it } from 'vitest'
import {
  isApprovalDecisionPath,
  isSecretReadPath,
  isSystemZoneRecord,
  isValidRouteId,
  signAccountAssertion,
  verifyAccountAssertion,
} from '../../../../packages/serverCore/ts/src/index.js'
import { canonicalJson, requestDigest } from '../../../../apps/coordinator/src/idempotency.js'
import { validateAuthzPolicy } from '../../../../apps/api/src/rego.js'

// Deterministic Mulberry32 PRNG so property failures are 100% reproducible.
function makeRng(seed: number) {
  let a = seed >>> 0
  return () => {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function randomString(rng: () => number, maxLen: number): string {
  const alphabet = [...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/ éñ日本語🚀']
  const len = Math.floor(rng() * maxLen)
  let out = ''
  for (let i = 0; i < len; i++) {
    out += alphabet[Math.floor(rng() * alphabet.length)]
  }
  return out
}

function randomObject(rng: () => number, depth = 0): Record<string, unknown> {
  const count = 1 + Math.floor(rng() * 5)
  const obj: Record<string, unknown> = {}
  for (let i = 0; i < count; i++) {
    const key = `k_${Math.floor(rng() * 1000)}_${i}`
    const kind = Math.floor(rng() * (depth >= 2 ? 4 : 6))
    if (kind === 0) obj[key] = randomString(rng, 24)
    else if (kind === 1) obj[key] = Math.floor((rng() - 0.5) * 10_000)
    else if (kind === 2) obj[key] = rng() > 0.5
    else if (kind === 3) obj[key] = null
    else if (kind === 4) obj[key] = [randomString(rng, 8), Math.floor(rng() * 100), null]
    else obj[key] = randomObject(rng, depth + 1)
  }
  return obj
}

function permuteKeys(value: unknown, rng: () => number): unknown {
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map((v) => permuteKeys(v, rng))
  const entries = Object.entries(value as Record<string, unknown>)
  for (let i = entries.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1))
    ;[entries[i], entries[j]] = [entries[j], entries[i]]
  }
  const out: Record<string, unknown> = {}
  for (const [k, v] of entries) out[k] = permuteKeys(v, rng)
  return out
}

describe('Property-based tests: canonicalJson & requestDigest (200 seeded trials)', () => {
  it('produces byte-identical canonical JSON and SHA-256 digests under arbitrary nested key permutations', () => {
    const rng = makeRng(20261206)
    for (let i = 0; i < 200; i++) {
      const original = randomObject(rng)
      const permuted = permuteKeys(original, rng)
      expect(canonicalJson(original)).toBe(canonicalJson(permuted))
      expect(requestDigest(original).equals(requestDigest(permuted))).toBe(true)
    }
  })

  it('produces distinct digests when any leaf value changes', () => {
    const rng = makeRng(991122)
    for (let i = 0; i < 100; i++) {
      const base = randomObject(rng)
      const mutated = { ...base, __sentinel: i + 1 }
      expect(requestDigest(base).equals(requestDigest(mutated))).toBe(false)
    }
  })
})

describe('Property-based tests: accountAssertion sign/verify round-trip & tamper detection (200 trials)', () => {
  it('round-trips arbitrary non-empty Unicode account IDs within 256B and rejects expiry/bit-flips', () => {
    const rng = makeRng(424242)
    const secret = 'property-test-admin-secret-key-0123456789'
    const now = 1_800_000_000
    for (let i = 0; i < 200; i++) {
      const accountId = `acct-${i}-${randomString(rng, 40)}`
      if (Buffer.byteLength(accountId, 'utf8') > 256) continue
      const token = signAccountAssertion(secret, accountId, now + 1)
      expect(verifyAccountAssertion(secret, token, now)).toEqual({ accountId })
      // Boundary: exp === now must reject
      expect(verifyAccountAssertion(secret, token, now + 1)).toBeNull()
      // Tamper final MAC character
      const last = token[token.length - 1]
      const flipped = token.slice(0, -1) + (last === 'A' ? 'B' : 'A')
      expect(verifyAccountAssertion(secret, flipped, now)).toBeNull()
    }
  })
})

describe('Boundary-value tests: route IDs, secret/approval paths, system zones, and Rego rules', () => {
  it('enforces exact length and character boundaries for isValidRouteId', () => {
    expect(isValidRouteId('')).toBe(false)
    expect(isValidRouteId('a')).toBe(true)
    expect(isValidRouteId('a'.repeat(128))).toBe(true)
    expect(isValidRouteId('a'.repeat(129))).toBe(false)
    expect(isValidRouteId('zone_1-prod.us:east')).toBe(true)
    expect(isValidRouteId('zone/1')).toBe(false)
    expect(isValidRouteId('zone\\1')).toBe(false)
    expect(isValidRouteId('zone\u00001')).toBe(false)
    expect(isValidRouteId('..')).toBe(false)
  })

  it('enforces exact HTTP verb and path boundaries on approval and secret-read classifiers', () => {
    expect(isApprovalDecisionPath('POST', '/v1/zones/z1/approvals/c1/approve')).toBe(true)
    expect(isApprovalDecisionPath('post', '/v1/zones/z1/approvals/c1/reject?reason=test')).toBe(true)
    expect(isApprovalDecisionPath('PUT', '/v1/zones/z1/approvals/c1/approve')).toBe(false)
    expect(isApprovalDecisionPath('POST', '/v1/zones/z1/approvals/c1/approve/extra')).toBe(false)

    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/a1/client-secret')).toBe(true)
    expect(isSecretReadPath('HEAD', '/v1/zones/z1/workloads/w1/secret')).toBe(true)
    expect(isSecretReadPath('POST', '/v1/zones/z1/applications/a1/client-secret')).toBe(false)
    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/a1')).toBe(false)

    expect(isSystemZoneRecord({ name: '  CARACAL.SYS/Control  ', slug: 'x' })).toBe(true)
    expect(isSystemZoneRecord({ name: null, slug: 'CARACAL-SYS-internal' })).toBe(true)
    expect(isSystemZoneRecord({ name: null, slug: null })).toBe(false)
  })

  it('rejects oversized, unterminated, unbalanced, and result-defining Rego inputs', () => {
    expect(validateAuthzPolicy('')).toBe('empty_policy')
    expect(validateAuthzPolicy('a'.repeat(257 * 1024))).toBe('content_too_large')
    expect(validateAuthzPolicy('# caracal:data-document\npackage caracal.authz\ngrants := "unterminated')).toBe('unterminated_string')
    expect(validateAuthzPolicy('# caracal:data-document\npackage caracal.authz\ngrants := {')).toBe('unbalanced_delimiters')
    expect(validateAuthzPolicy('# caracal:data-document\npackage caracal.authz\nresult["allow"] := true')).toBe(
      'data_document_must_not_define_result',
    )
  })
})
