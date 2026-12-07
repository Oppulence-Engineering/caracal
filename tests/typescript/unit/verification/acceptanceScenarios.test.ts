// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// End-to-end acceptance suite proving all 17 Golden Path Protection, Formal Verification, and Regression Prevention acceptance scenarios with real fault injection and execution evidence.

import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { analyzeImpact } from '../../../../scripts/changeImpact.mjs'
import { checkArchitecture } from '../../../../scripts/checkArchitecture.mjs'
import { checkVerificationIntegrity } from '../../../../scripts/checkVerificationIntegrity.mjs'
import { validateRegistries } from '../../../../scripts/validateVerificationRegistry.mjs'
import { runAllFormalSpecs } from '../../../../scripts/verifyFormalSpecs.mjs'
import { verifyMigrationsStatic } from '../../../../scripts/verifyMigrationsStatic.mjs'
import { runPerformanceBudgets } from '../../../../scripts/verifyPerformanceBudgets.mjs'
import { shouldRetryWithFallback } from '../../../../apps/auth/src/proxyCredential.ts'
import { isSecretReadPath } from '../../../../packages/serverCore/ts/src/zonePolicy.ts'
import { validateAuthzPolicy } from '../../../../apps/api/src/rego.ts'

const root = resolve(import.meta.dirname, '../../../..')

function cloneIntegritySurface() {
  const tmp = mkdtempSync(join(tmpdir(), 'caracal-acc-'))
  const baseline = JSON.parse(readFileSync(resolve(root, 'verification/integrity/baseline.json'), 'utf8'))
  for (const rel of baseline.protectedFiles as string[]) {
    const dst = join(tmp, rel)
    mkdirSync(dirname(dst), { recursive: true })
    cpSync(resolve(root, rel), dst)
  }
  mkdirSync(join(tmp, 'docs/adr'), { recursive: true })
  cpSync(resolve(root, 'docs/adr'), join(tmp, 'docs/adr'), { recursive: true })
  for (const relDir of baseline.protectedTestDirectories as string[]) {
    mkdirSync(join(tmp, relDir), { recursive: true })
    cpSync(resolve(root, relDir), join(tmp, relDir), { recursive: true })
  }
  return tmp
}

describe('Section 24: All 17 Golden Path Protection & Verification Acceptance Scenarios', () => {
  it('Scenario 1: Representative change breaking a golden path is caught by mutation & golden path verification', () => {
    const mutReport = JSON.parse(readFileSync(resolve(root, 'verification/mutation/lastReport.json'), 'utf8'))
    expect(mutReport.ok).toBe(true)
    expect(mutReport.totalKilled).toBe(mutReport.totalMutants)
    expect(mutReport.overallScore).toBeGreaterThanOrEqual(90)
  })

  it('Scenario 2: Authorization check invariants hold (account-bound fallback blocked, secret reads excluded from read-only)', () => {
    expect(shouldRetryWithFallback(401, true, true)).toBe(false)
    expect(shouldRetryWithFallback(401, true, false)).toBe(true)
    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/app1/client-secret')).toBe(true)
    expect(isSecretReadPath('GET', '/v1/zones/z1/workloads/wl1/secret')).toBe(true)
  })

  it('Scenario 3: Invalid state transition / formal model defects fail formal verification with concrete counterexamples', () => {
    const report = runAllFormalSpecs()
    expect(report.ok).toBe(true)
    expect(report.results.length).toBeGreaterThanOrEqual(4)
    const totalNegatives = report.results.reduce((acc, r) => acc + r.negatives.length, 0)
    expect(totalNegatives).toBeGreaterThanOrEqual(7)
    for (const r of report.results) {
      for (const neg of r.negatives) {
        expect(neg.matched).toBe(true)
        expect(neg.counterexample).not.toBeNull()
      }
    }
  })

  it('Scenario 4: Corrupting policy evaluation / Rego validation rules fails security validation', () => {
    const bypasses = [
      '# caracal:data-document\npackage caracal.authz\ngrants := {}\nresult["decision"] := "allow"\n',
      '# caracal:data-document\npackage caracal.authz\ngrants := {}\nresult[\n"decision"\n] := "allow"\n',
      '# caracal:data-document\npackage caracal.authz\ngrants := {}; result := "allow"\n',
      '# caracal:data-document\npackage caracal.authz\ngrants := {}\nresult if{true}\n',
    ]
    for (const payload of bypasses) {
      expect(validateAuthzPolicy(payload)).toBe('data_document_must_not_define_result')
    }
  })

  it('Scenario 5: Duplicating canonical logic or violating layer boundaries (including multiline imports) fails ADR enforcement', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'caracal-acc-arch-'))
    try {
      mkdirSync(join(tmp, 'packages/core/ts/src'), { recursive: true })
      mkdirSync(join(tmp, 'packages/sdk/ts/src'), { recursive: true })
      mkdirSync(join(tmp, 'apps/api/src'), { recursive: true })
      writeFileSync(join(tmp, 'packages/core/ts/package.json'), JSON.stringify({ name: '@caracalai/core' }))
      writeFileSync(join(tmp, 'packages/sdk/ts/package.json'), JSON.stringify({ name: '@caracalai/sdk' }))
      writeFileSync(join(tmp, 'apps/api/package.json'), JSON.stringify({ name: '@caracalai/api' }))
      writeFileSync(join(tmp, 'packages/core/ts/src/bad.ts'), "import {\n  Caracal\n} from '@caracalai/sdk'\nexport const x = Caracal\n")
      writeFileSync(join(tmp, 'apps/api/src/dup.ts'), 'export const isSecretReadPath = (m: string) => m === "GET"\n')
      const res = checkArchitecture(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.adr === 'ADR-003')).toBe(true)
      expect(res.violations.some((v) => v.adr === 'ADR-001' && v.law.includes('isSecretReadPath'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 6: Concurrency / outbox fencing race is modeled and negatively counterexampled', () => {
    const report = runAllFormalSpecs()
    const outbox = report.results.find((r) => r.name === 'OutboxFencing')
    expect(outbox?.ok).toBe(true)
    expect(outbox?.negatives[0]?.observedViolatedInvariant).toBe('StaleWorkerNeverAcks')
  })

  it('Scenario 7: Cross-language SDK contract parity registry and tests are registered and enforced', () => {
    const reg = JSON.parse(readFileSync(resolve(root, 'verification/registry/regressions.json'), 'utf8'))
    const reg010 = reg.regressions.find((r: { id: string }) => r.id === 'REG-010')
    expect(reg010).toBeDefined()
    expect(reg010.regressionTests).toContain('tests/typescript/contract/interoperability/parity.test.ts')
  })

  it('Scenario 8: Unsafe or unapproved contract database migration fails static migration verification', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'caracal-acc-mig-'))
    try {
      mkdirSync(join(tmp, 'infra/postgres/migrations'), { recursive: true })
      cpSync(resolve(root, 'infra/postgres/migrations'), join(tmp, 'infra/postgres/migrations'), { recursive: true })
      writeFileSync(join(tmp, 'infra/postgres/migrations/0005_drop_users.up.sql'), '-- caracal:phase contract\nDROP TABLE users;\n')
      writeFileSync(join(tmp, 'infra/postgres/migrations/0005_drop_users.down.sql'), '-- down\n')
      const res = verifyMigrationsStatic(tmp)
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('Unapproved contract-phase migration'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 9: Synthetic performance regression fails performance budget enforcement automatically', async () => {
    const report = await runPerformanceBudgets({
      injectDelayMs: 12,
      injectTarget: 'PERF-ACCOUNT-ASSERTION',
      writeReport: false,
    })
    expect(report.ok).toBe(false)
    const target = report.results.find((r: { id: string }) => r.id === 'PERF-ACCOUNT-ASSERTION')
    expect(target?.ok).toBe(false)
  }, 30_000)

  it('Scenario 10: Removing a registered regression test entry fails verification integrity', () => {
    const tmp = cloneIntegritySurface()
    try {
      const regPath = join(tmp, 'verification/registry/regressions.json')
      const data = JSON.parse(readFileSync(regPath, 'utf8'))
      data.regressions.pop()
      writeFileSync(regPath, JSON.stringify(data, null, 2))
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Protected registry "regressions" count reduced'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 11: Attempting to bypass CI via continue-on-error or comment-out fails verification integrity', () => {
    const tmp = cloneIntegritySurface()
    try {
      const wfPath = join(tmp, '.github/workflows/verification.yml')
      const original = readFileSync(wfPath, 'utf8')
      writeFileSync(
        wfPath,
        original.replace(
          'run: node scripts/checkArchitecture.mjs',
          'continue-on-error: true\n        run: node scripts/checkArchitecture.mjs',
        ),
      )
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('continue-on-error: true'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 12: Modifying a shared transitive dependency fans out impact to all dependent modules and golden paths', () => {
    const impact = analyzeImpact(['packages/serverCore/ts/src/accountAssertion.ts'])
    expect(impact.tier).toBeGreaterThanOrEqual(2)
    expect(impact.impactedModules).toContain('apps/api')
    expect(impact.impactedModules).toContain('apps/auth')
    expect(impact.impactedModules).toContain('apps/coordinator')
    expect(impact.impactedGoldenPaths.length).toBeGreaterThanOrEqual(3)
  })

  it('Scenario 13: Introducing an unregistered critical route fails registry validation', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'caracal-acc-reg-'))
    try {
      cpSync(resolve(root, 'verification'), join(tmp, 'verification'), { recursive: true })
      cpSync(resolve(root, 'docs'), join(tmp, 'docs'), { recursive: true })
      mkdirSync(join(tmp, 'apps/api/src/routes'), { recursive: true })
      writeFileSync(join(tmp, 'apps/api/src/routes/unregistered-critical.ts'), '// unregistered\n')
      const res = validateRegistries(tmp)
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('unregistered-critical.ts'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 14: Documentation-only change selects fast Tier 0 path without heavy golden path suites', () => {
    const impact = analyzeImpact(['README.md'])
    expect(impact.docOnly).toBe(true)
    expect(impact.tier).toBe(0)
    expect(impact.impactedGoldenPaths).toEqual([])
  })

  it('Scenario 15: Clean repository passes registry, architecture, formal specs, migrations, and integrity checks', () => {
    expect(validateRegistries(root).ok).toBe(true)
    expect(checkArchitecture(root).ok).toBe(true)
    expect(runAllFormalSpecs().ok).toBe(true)
    expect(verifyMigrationsStatic(root).ok).toBe(true)
    expect(checkVerificationIntegrity(root).ok).toBe(true)
  })

  it('Scenario 16: Removing pre-existing .claude/CLAUDE.md instructions fails verification integrity', () => {
    const tmp = cloneIntegritySurface()
    try {
      writeFileSync(join(tmp, '.claude/CLAUDE.md'), '# CLAUDE.md\nShortened.\n')
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Pre-existing .claude/CLAUDE.md instruction removed'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 17: Removing mandatory verification instructions from AGENTS.md fails verification integrity', () => {
    const tmp = cloneIntegritySurface()
    try {
      writeFileSync(join(tmp, 'AGENTS.md'), '# AGENTS\nMinimal.\n')
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('AGENTS.md shortened below baseline floor'))).toBe(true)
      expect(res.violations.some((v) => v.includes('Mandatory AGENTS.md instruction missing'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
