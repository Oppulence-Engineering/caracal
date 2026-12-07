// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Executes formal TLA+ bounded state-space verification, confirms all negative defective counterexamples fail as expected, and verifies implementation conformance.

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { runAllFormalSpecs } from '../../../../scripts/verifyFormalSpecs.mjs'

const root = resolve(import.meta.dirname, '../../../..')

describe('Formal TLA+ behavioral specifications & negative counterexamples (ADR-006)', () => {
  it('exhaustively verifies all 4 positive state-machine models and confirms all 7 negative defective counterexamples', () => {
    const report = runAllFormalSpecs()
    expect(report.ok).toBe(true)
    expect(report.results).toHaveLength(4)

    for (const spec of report.results) {
      expect(spec.ok, `${spec.id} (${spec.name}) failed`).toBe(true)
      expect(spec.statesExplored).toBeGreaterThan(0)
      expect(spec.negatives.length).toBeGreaterThan(0)
      for (const neg of spec.negatives) {
        expect(neg.matched, `Negative model ${neg.id} did not trigger ${neg.expectedViolatedInvariant}`).toBe(true)
        expect(neg.observedViolatedInvariant).toBe(neg.expectedViolatedInvariant)
        expect(Array.isArray(neg.counterexample) && neg.counterexample.length).toBeGreaterThan(1)
      }
    }
  })

  it('verifies implementation conformance hooks exist in protected state-machine files', () => {
    const delegationsSrc = readFileSync(resolve(root, 'apps/coordinator/src/routes/delegations.ts'), 'utf8')
    expect(delegationsSrc).toContain('parents.length > 0 || body.parent_edge_id')
    expect(delegationsSrc).toContain('bumpDelegationEpoch')

    const invocationsSrc = readFileSync(resolve(root, 'apps/coordinator/src/routes/invocations.ts'), 'utf8')
    expect(invocationsSrc).toContain("(status = 'failed' AND attempts < max_attempts)")

    const deadlineSrc = readFileSync(resolve(root, 'apps/coordinator/src/jobs/deadline-enforcer.ts'), 'utf8')
    expect(deadlineSrc).toContain("WHEN i.status = 'cancel_requested' THEN 'canceled'")

    const outboxSrc = readFileSync(resolve(root, 'apps/api/src/outbox.ts'), 'utf8')
    expect(outboxSrc).toContain('locked_by = $2 AND attempts = $3 AND dispatched_at IS NULL')

    const stsExchangeSrc = readFileSync(resolve(root, 'services/sts/internal/exchange.go'), 'utf8')
    expect(stsExchangeSrc).toContain('sameApprovalPolicy(bundle, result.Bundle)')
  })
})
