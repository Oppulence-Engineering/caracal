#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Generates Caracal's machine-readable and Markdown engineering quality dashboard distinguishing measured guarantees, inferred coverage, and unverified behavior.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { validateRegistries } from './validateVerificationRegistry.mjs'
import { checkArchitecture } from './checkArchitecture.mjs'
import { runAllFormalSpecs } from './verifyFormalSpecs.mjs'
import { verifyMigrationsStatic } from './verifyMigrationsStatic.mjs'
import { checkVerificationIntegrity } from './checkVerificationIntegrity.mjs'
import { analyzeImpact } from './changeImpact.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const JSON_OUT = resolve(root, 'verification/dashboard/qualityReport.json')
const MD_OUT = resolve(root, 'verification/dashboard/QUALITY_REPORT.md')

function readJsonIfExists(rel) {
  const abs = resolve(root, rel)
  return existsSync(abs) ? JSON.parse(readFileSync(abs, 'utf8')) : null
}

export function generateDashboard() {
  const start = Date.now()
  const registry = validateRegistries(root)
  const arch = checkArchitecture(root)
  const formal = runAllFormalSpecs()
  const migrations = verifyMigrationsStatic(root)
  const integrity = checkVerificationIntegrity(root)

  const gpData = readJsonIfExists('verification/registry/goldenPaths.json') ?? { goldenPaths: [] }
  const invData = readJsonIfExists('verification/registry/invariants.json') ?? { invariants: [] }
  const regData = readJsonIfExists('verification/registry/regressions.json') ?? { regressions: [] }
  const riskData = readJsonIfExists('verification/audit/riskInventory.json') ?? { risks: [] }
  const mutationReport = readJsonIfExists('verification/mutation/lastReport.json')
  const perfReport = readJsonIfExists('verification/performance/lastReport.json')

  // Spot-check change-impact accuracy across representative scenarios
  const docImpact = analyzeImpact(['README.md'], root)
  const sharedImpact = analyzeImpact(['packages/serverCore/ts/src/zonePolicy.ts'], root)
  const impactAccuracyChecks = [
    {
      scenario: 'unrelated_doc_change',
      expected: 'tier=0, docOnly=true',
      passed: docImpact.tier === 0 && docImpact.docOnly === true && docImpact.impactedGoldenPaths.length === 0,
    },
    {
      scenario: 'shared_server_core_change',
      expected: 'tier>=2, selects GP-AUTH-002 + GP-API-001 + GP-COORD-001',
      passed:
        sharedImpact.tier >= 2 &&
        sharedImpact.impactedGoldenPaths.includes('GP-AUTH-002') &&
        sharedImpact.impactedGoldenPaths.includes('GP-API-001') &&
        sharedImpact.impactedGoldenPaths.includes('GP-COORD-001'),
    },
  ]

  const goldenPaths = gpData.goldenPaths
  const protectedGoldenPaths = goldenPaths.filter(
    (gp) =>
      gp.tests?.unit?.length > 0 &&
      gp.tests?.integration?.length > 0 &&
      gp.tests?.contract?.length > 0 &&
      gp.tests?.e2e?.length > 0 &&
      gp.invariants?.length > 0,
  )
  const missingFormalSpecs = goldenPaths.filter((gp) => !(gp.specifications ?? []).some((s) => s.endsWith('.tla'))).map((gp) => gp.id)
  const missingE2eCoverage = goldenPaths.filter((gp) => (gp.tests?.e2e ?? []).length === 0).map((gp) => gp.id)

  const openRisks = (riskData.risks ?? []).filter((r) => r.status !== 'resolved')
  const resolvedRisks = (riskData.risks ?? []).filter((r) => r.status === 'resolved')

  const durationMs = Date.now() - start

  const report = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    generationDurationMs: durationMs,
    measuredGuarantees: {
      registryValidationOk: registry.ok,
      registeredGoldenPaths: goldenPaths.length,
      protectedGoldenPaths: protectedGoldenPaths.length,
      registeredInvariants: invData.invariants.length,
      invariantsWithPositiveAndNegativeTests: invData.invariants.filter(
        (i) => (i.positiveTests?.length ?? 0) > 0 && (i.negativeTests?.length ?? 0) > 0,
      ).length,
      registeredRegressions: regData.regressions.length,
      architecturalEnforcementOk: arch.ok,
      architecturalViolations: arch.violations.length,
      filesCheckedByArchitecture: arch.filesChecked,
      formalVerificationOk: formal.ok,
      formalModelsVerified: formal.results.filter((r) => r.ok).length,
      formalTotalStatesExplored: formal.results.reduce((acc, r) => acc + (r.statesExplored ?? 0), 0),
      staticMigrationVerificationOk: migrations.ok,
      verificationIntegrityOk: integrity.ok,
      integrityViolations: integrity.violations.length,
      mutationTestingMeasured: Boolean(mutationReport),
      mutationOverallScore: mutationReport?.overallScore ?? null,
      mutationKilled: mutationReport?.totalKilled ?? null,
      mutationTotal: mutationReport?.totalMutants ?? null,
      survivingMutations: mutationReport ? mutationReport.modules.flatMap((m) => m.survivors ?? []) : [],
      performanceBudgetsMeasured: Boolean(perfReport),
      performanceBudgetViolations: perfReport ? perfReport.results.filter((r) => !r.ok).length : null,
      changeImpactAccuracyOk: impactAccuracyChecks.every((c) => c.passed),
      impactAccuracyChecks,
      unregisteredCriticalFiles: registry.stats.unregisteredCriticalFiles ?? [],
    },
    inferredCoverage: {
      ciLiveE2eScripts: [
        'tests/typescript/e2e/protected-resource.mjs',
        'tests/typescript/e2e/agent-launch.mjs',
        'tests/go/e2e/sts_exchange_test.go',
      ],
      ciPostgresIntegrationSuites: [
        'tests/typescript/integration/api/postgres-migrations.test.ts',
        'tests/typescript/integration/api/postgres-reliability.test.ts',
        'tests/typescript/integration/postgres/schema.test.ts',
      ],
      note: 'Live PostgreSQL, Redis, Docker Compose, and Kubernetes Helm E2E suites execute in GitHub Actions jobs (postgres, e2e, helmInstall) where ephemeral infrastructure is provisioned.',
    },
    unverifiedBehaviorAndGaps: {
      goldenPathsWithoutTlaSpec: missingFormalSpecs,
      missingE2eCoverage,
      openAuditRisks: openRisks.map((r) => ({ id: r.id, severity: r.severity, module: r.module, title: r.title })),
      resolvedAuditRisksCount: resolvedRisks.length,
      flakyTestsTracked: 0,
      platformControlLimitations: [
        'GitHub repository branch protection, merge queues, and admin bypass controls are configured in GitHub Settings outside git-tracked files.',
        'Full browser visual screenshot diffing requires a live running web+auth+api stack.',
      ],
    },
  }

  const md = [
    '# Caracal Engineering Quality Dashboard',
    '',
    `Generated: \`${report.generatedAt}\` (duration: ${durationMs}ms)`,
    '',
    '## 1. Measured Guarantees (Executed Locally & in CI)',
    '',
    '| Metric | Status / Value |',
    '|---|---|',
    `| Registered Golden Paths | ${report.measuredGuarantees.registeredGoldenPaths} (${report.measuredGuarantees.protectedGoldenPaths} protected across unit/integration/contract/e2e) |`,
    `| Registered Business Invariants | ${report.measuredGuarantees.registeredInvariants} (${report.measuredGuarantees.invariantsWithPositiveAndNegativeTests} with positive + negative tests) |`,
    `| Permanent Registered Regressions | ${report.measuredGuarantees.registeredRegressions} (${resolvedRisks.length} audit risks resolved) |`,
    `| Registry & Critical File Validation | ${registry.ok ? 'PASS' : 'FAIL'} (${report.measuredGuarantees.unregisteredCriticalFiles.length} unregistered critical files) |`,
    `| Architectural ADR Enforcement | ${arch.ok ? 'PASS' : 'FAIL'} (${arch.filesChecked} files checked, ${arch.violations.length} violations) |`,
    `| Formal TLA+ / State-Space Verification | ${formal.ok ? 'PASS' : 'FAIL'} (${report.measuredGuarantees.formalModelsVerified}/${formal.results.length} specs, ${report.measuredGuarantees.formalTotalStatesExplored} states explored) |`,
    `| Static Database Migration Safety | ${migrations.ok ? 'PASS' : 'FAIL'} |`,
    `| Verification Infrastructure Integrity | ${integrity.ok ? 'PASS' : 'FAIL'} (${integrity.violations.length} violations) |`,
    `| Mutation Testing Score | ${mutationReport ? `${mutationReport.overallScore}% (${mutationReport.totalKilled}/${mutationReport.totalMutants} killed, ${report.measuredGuarantees.survivingMutations.length} survivors)` : 'Not yet measured'} |`,
    `| Performance Budget Violations | ${perfReport ? `${report.measuredGuarantees.performanceBudgetViolations} violations across ${perfReport.results.length} budgets` : 'Not yet measured'} |`,
    `| Change-Impact Analysis Accuracy | ${report.measuredGuarantees.changeImpactAccuracyOk ? 'PASS' : 'FAIL'} |`,
    '',
    '## 2. Inferred Coverage (Ephemeral CI Infrastructure)',
    '',
    `- **Live E2E**: ${report.inferredCoverage.ciLiveE2eScripts.join(', ')}`,
    `- **Live Postgres Integration**: ${report.inferredCoverage.ciPostgresIntegrationSuites.join(', ')}`,
    `- ${report.inferredCoverage.note}`,
    '',
    '## 3. Unverified Behavior & Prioritized Open Gaps',
    '',
    `- **Golden paths with prose audit spec instead of TLA+ model**: ${missingFormalSpecs.join(', ') || 'None'}`,
    `- **Open prioritized audit risks (${openRisks.length})**:`,
    ...openRisks.map((r) => `  - **${r.id}** (${r.severity}, \`${r.module}\`): ${r.title}`),
    '- **Platform & environment limitations**:',
    ...report.unverifiedBehaviorAndGaps.platformControlLimitations.map((l) => `  - ${l}`),
    '',
  ].join('\n')

  mkdirSync(dirname(JSON_OUT), { recursive: true })
  writeFileSync(JSON_OUT, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
  writeFileSync(MD_OUT, md, 'utf8')
  return report
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const report = generateDashboard()
  console.log(
    `Generated quality dashboard: ${report.measuredGuarantees.protectedGoldenPaths}/${report.measuredGuarantees.registeredGoldenPaths} protected golden paths, mutation=${report.measuredGuarantees.mutationOverallScore ?? 'pending'}%, openRisks=${report.unverifiedBehaviorAndGaps.openAuditRisks.length}`,
  )
}
