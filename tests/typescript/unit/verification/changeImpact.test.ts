// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Tests for the change-impact analysis engine covering direct changes, transitive dependency fan-out, fast doc-only paths, and fail-closed unknown paths.

import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { analyzeImpact } from '../../../../scripts/changeImpact.mjs'

const root = resolve(import.meta.dirname, '../../../..')

describe('Change-impact analysis engine (ADR-005)', () => {
  it('keeps unrelated documentation changes fast at Tier 0 without selecting expensive suites', () => {
    const impact = analyzeImpact(['README.md', 'docs/src/content/docs/guides/index.mdx'], root)
    expect(impact.tier).toBe(0)
    expect(impact.docOnly).toBe(true)
    expect(impact.failClosed).toBe(false)
    expect(impact.impactedGoldenPaths).toEqual([])
    expect(impact.selectedTests).toEqual([])
    expect(impact.requiredChecks).toContain('docs')
  })

  it('fans out a shared @caracalai/server-core change transitively to all dependent golden paths', () => {
    const impact = analyzeImpact(['packages/serverCore/ts/src/zonePolicy.ts'], root)
    expect(impact.tier).toBeGreaterThanOrEqual(2)
    expect(impact.docOnly).toBe(false)
    expect(impact.impactedModules).toContain('packages/serverCore/ts')
    expect(impact.impactedModules).toContain('apps/api')
    expect(impact.impactedModules).toContain('apps/auth')
    expect(impact.impactedModules).toContain('apps/coordinator')
    expect(impact.impactedGoldenPaths).toContain('GP-AUTH-002')
    expect(impact.impactedGoldenPaths).toContain('GP-API-001')
    expect(impact.impactedGoldenPaths).toContain('GP-COORD-001')
  })

  it('selects formal spec verification when a state-machine implementation changes', () => {
    const impact = analyzeImpact(['apps/coordinator/src/routes/delegations.ts'], root)
    expect(impact.tier).toBeGreaterThanOrEqual(2)
    expect(impact.impactedGoldenPaths).toContain('GP-COORD-002')
    expect(impact.impactedSpecs).toContain('SPEC-DELEGATION-001')
    expect(impact.requiredChecks).toContain('tier2:formal')
  })

  it('selects migration verification and database golden paths when a SQL migration changes', () => {
    const impact = analyzeImpact(['infra/postgres/migrations/0004_audit_chain_head_indexes.up.sql'], root)
    expect(impact.tier).toBeGreaterThanOrEqual(3)
    expect(impact.requiredChecks).toContain('tier2:migrations')
    expect(impact.impactedGoldenPaths).toContain('GP-API-001')
    expect(impact.impactedGoldenPaths).toContain('GP-AUDIT-001')
  })

  it('fails closed to Tier 3 when an unmapped root code file changes', () => {
    const impact = analyzeImpact(['custom-unmapped-service/server.ts'], root)
    expect(impact.failClosed).toBe(true)
    expect(impact.tier).toBeGreaterThanOrEqual(3)
    expect(impact.impactedGoldenPaths.length).toBeGreaterThanOrEqual(14)
  })
})
