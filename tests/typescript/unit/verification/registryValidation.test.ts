// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Positive and negative tests for Caracal's golden path, invariant, regression, and specification registry validator.

import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { validateRegistries } from '../../../../scripts/validateVerificationRegistry.mjs'

const root = resolve(import.meta.dirname, '../../../..')

describe('Registry validation (ADR-002, ADR-004, ADR-005, ADR-011)', () => {
  it('passes against the real repository with zero missing references or unregistered critical files', () => {
    const res = validateRegistries(root)
    expect(res.errors).toEqual([])
    expect(res.ok).toBe(true)
    expect(res.stats.goldenPathCount).toBeGreaterThanOrEqual(14)
    expect(res.stats.invariantCount).toBeGreaterThanOrEqual(20)
    expect(res.stats.unregisteredCriticalFiles).toEqual([])
  })

  it('fails when an unregistered critical route implementation exists', () => {
    const res = validateRegistries(root, {
      criticalFiles: ['apps/api/src/routes/unregistered-critical-billing.ts'],
    })
    expect(res.ok).toBe(false)
    expect(
      res.errors.some((e) => e.includes('Unregistered critical implementation') && e.includes('unregistered-critical-billing.ts')),
    ).toBe(true)
  })

  it('fails when two golden paths claim duplicate canonicalImplementation ownership', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'caracal-reg-dup-'))
    try {
      const gpPath = join(tmp, 'goldenPaths.json')
      cpSync(resolve(root, 'verification/registry/goldenPaths.json'), gpPath)
      const data = JSON.parse(readFileSync(gpPath, 'utf8'))
      data.goldenPaths[1].canonicalImplementation = data.goldenPaths[0].canonicalImplementation
      writeFileSync(gpPath, JSON.stringify(data, null, 2))

      const res = validateRegistries(root, { goldenPathsPath: gpPath })
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('Duplicate canonicalImplementation ownership'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('fails when an invariant lacks negative verification tests', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'caracal-reg-inv-'))
    try {
      const invPath = join(tmp, 'invariants.json')
      cpSync(resolve(root, 'verification/registry/invariants.json'), invPath)
      const data = JSON.parse(readFileSync(invPath, 'utf8'))
      data.invariants[0].negativeTests = []
      writeFileSync(invPath, JSON.stringify(data, null, 2))

      const res = validateRegistries(root, { invariantsPath: invPath })
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('has no negativeTests'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
