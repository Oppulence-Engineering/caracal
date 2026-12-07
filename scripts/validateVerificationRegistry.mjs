#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Validates Caracal's golden path, invariant, regression, and specification registries and detects unregistered critical implementations.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function toPosix(p) {
  return p.replaceAll('\\', '/')
}

function listFiles(baseDir, relDir, filterFn) {
  const fullDir = resolve(baseDir, relDir)
  if (!existsSync(fullDir)) return []
  const out = []
  for (const name of readdirSync(fullDir)) {
    const full = resolve(fullDir, name)
    if (!statSync(full).isFile()) continue
    const rel = toPosix(relative(baseDir, full))
    if (filterFn(rel)) out.push(rel)
  }
  return out.sort()
}

export function discoverCriticalFiles(baseDir = defaultRoot) {
  return [
    ...listFiles(baseDir, 'apps/api/src/routes', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'apps/auth/src', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'apps/coordinator/src/routes', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'packages/identity/ts/src', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'packages/verify/ts/src', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'packages/revocation/ts/src', (f) => f.endsWith('.ts')),
    ...listFiles(baseDir, 'services/sts/internal', (f) => f.endsWith('.go') && !f.endsWith('_test.go')),
    ...listFiles(baseDir, 'services/gateway/internal', (f) => f.endsWith('.go') && !f.endsWith('_test.go')),
    ...listFiles(baseDir, 'services/audit/internal', (f) => f.endsWith('.go') && !f.endsWith('_test.go')),
  ].sort()
}

export function validateRegistries(baseDir = defaultRoot, options = {}) {
  const errors = []
  const gpPath = resolve(baseDir, options.goldenPathsPath ?? 'verification/registry/goldenPaths.json')
  const invPath = resolve(baseDir, options.invariantsPath ?? 'verification/registry/invariants.json')
  const regPath = resolve(baseDir, options.regressionsPath ?? 'verification/registry/regressions.json')
  const specPath = resolve(baseDir, options.specMappingPath ?? 'verification/formal/specMapping.json')

  for (const [label, filePath] of [
    ['goldenPaths', gpPath],
    ['invariants', invPath],
    ['regressions', regPath],
    ['specMapping', specPath],
  ]) {
    if (!existsSync(filePath)) {
      errors.push(`[ADR-005] Missing registry file (${label}): ${toPosix(relative(baseDir, filePath))}`)
    }
  }
  if (errors.length > 0) return { ok: false, errors, stats: {} }

  const gpData = JSON.parse(readFileSync(gpPath, 'utf8'))
  const invData = JSON.parse(readFileSync(invPath, 'utf8'))
  const regData = JSON.parse(readFileSync(regPath, 'utf8'))
  const specData = JSON.parse(readFileSync(specPath, 'utf8'))

  const gpIds = new Set()
  const canonicalOwners = new Map()
  const registeredFiles = new Set()
  const invIds = new Set()

  const requireFile = (context, rel) => {
    if (typeof rel !== 'string' || rel.trim() === '') {
      errors.push(`[ADR-005] ${context}: empty file reference`)
      return
    }
    if (!existsSync(resolve(baseDir, rel))) {
      errors.push(`[ADR-005] ${context}: referenced path does not exist: ${rel}`)
    }
  }

  // Validate invariants first to index IDs
  for (const inv of invData.invariants ?? []) {
    if (!inv.id || !inv.name || !inv.statement) {
      errors.push(`[ADR-004] Invariant missing required metadata: ${JSON.stringify(inv)}`)
      continue
    }
    if (invIds.has(inv.id)) {
      errors.push(`[ADR-004] Duplicate invariant ID: ${inv.id}`)
    }
    invIds.add(inv.id)
    if (!Array.isArray(inv.positiveTests) || inv.positiveTests.length === 0) {
      errors.push(`[ADR-004] Invariant ${inv.id} has no positiveTests`)
    } else {
      for (const t of inv.positiveTests) requireFile(`Invariant ${inv.id} positiveTest`, t)
    }
    if (!Array.isArray(inv.negativeTests) || inv.negativeTests.length === 0) {
      errors.push(`[ADR-004] Invariant ${inv.id} has no negativeTests`)
    } else {
      for (const t of inv.negativeTests) requireFile(`Invariant ${inv.id} negativeTest`, t)
    }
    for (const spec of inv.specifications ?? []) requireFile(`Invariant ${inv.id} spec`, spec)
    for (const adr of inv.adrs ?? []) requireFile(`Invariant ${inv.id} ADR`, `docs/adr/${adr}.md`)
  }

  // Validate golden paths
  const requiredGpFields = [
    'id',
    'description',
    'criticality',
    'owningModule',
    'entryPoints',
    'canonicalImplementation',
    'protectedFiles',
    'transitiveDependencies',
    'databaseModels',
    'invariants',
    'specifications',
    'tests',
    'securityRequirements',
    'performanceRequirements',
    'adrs',
    'requiredCiChecks',
  ]

  for (const gp of gpData.goldenPaths ?? []) {
    for (const field of requiredGpFields) {
      if (gp[field] === undefined || gp[field] === null) {
        errors.push(`[ADR-005] Golden path ${gp.id ?? '<unknown>'} missing required field: ${field}`)
      }
    }
    if (!gp.id) continue
    if (gpIds.has(gp.id)) errors.push(`[ADR-002] Duplicate golden path ID: ${gp.id}`)
    gpIds.add(gp.id)

    if (canonicalOwners.has(gp.canonicalImplementation)) {
      errors.push(
        `[ADR-002] Duplicate canonicalImplementation ownership for ${gp.canonicalImplementation}: claimed by ${canonicalOwners.get(gp.canonicalImplementation)} and ${gp.id}`,
      )
    } else if (gp.canonicalImplementation) {
      canonicalOwners.set(gp.canonicalImplementation, gp.id)
      registeredFiles.add(gp.canonicalImplementation)
      requireFile(`Golden path ${gp.id} canonicalImplementation`, gp.canonicalImplementation)
    }

    for (const ep of gp.entryPoints ?? []) {
      registeredFiles.add(ep)
      requireFile(`Golden path ${gp.id} entryPoint`, ep)
    }
    for (const pf of gp.protectedFiles ?? []) {
      registeredFiles.add(pf)
      requireFile(`Golden path ${gp.id} protectedFile`, pf)
    }
    for (const dep of gp.transitiveDependencies ?? []) requireFile(`Golden path ${gp.id} transitiveDependency`, dep)
    for (const spec of gp.specifications ?? []) requireFile(`Golden path ${gp.id} specification`, spec)
    for (const adr of gp.adrs ?? []) requireFile(`Golden path ${gp.id} ADR`, `docs/adr/${adr}.md`)

    for (const invId of gp.invariants ?? []) {
      if (!invIds.has(invId)) {
        errors.push(`[ADR-004] Golden path ${gp.id} references unknown invariant: ${invId}`)
      }
    }

    const testLayers = ['unit', 'integration', 'contract', 'e2e']
    for (const layer of testLayers) {
      const list = gp.tests?.[layer]
      if (!Array.isArray(list) || list.length === 0) {
        errors.push(`[ADR-005] Golden path ${gp.id} missing required test layer: tests.${layer}`)
      } else {
        for (const testFile of list) requireFile(`Golden path ${gp.id} tests.${layer}`, testFile)
      }
    }
  }

  // Validate invariant -> goldenPath back-references
  for (const inv of invData.invariants ?? []) {
    for (const gpId of inv.goldenPaths ?? []) {
      if (!gpIds.has(gpId)) {
        errors.push(`[ADR-004] Invariant ${inv.id} references unknown golden path: ${gpId}`)
      }
    }
  }

  // Validate regressions registry
  for (const reg of regData.regressions ?? []) {
    if (!reg.id || !reg.title) {
      errors.push(`[ADR-011] Regression entry missing id/title: ${JSON.stringify(reg)}`)
      continue
    }
    if (!Array.isArray(reg.regressionTests) || reg.regressionTests.length === 0) {
      errors.push(`[ADR-011] Regression ${reg.id} has no regressionTests`)
    } else {
      for (const t of reg.regressionTests) requireFile(`Regression ${reg.id} test`, t)
    }
    for (const gpId of reg.goldenPaths ?? []) {
      if (!gpIds.has(gpId)) errors.push(`[ADR-011] Regression ${reg.id} references unknown golden path: ${gpId}`)
    }
    for (const invId of reg.invariants ?? []) {
      if (!invIds.has(invId)) errors.push(`[ADR-011] Regression ${reg.id} references unknown invariant: ${invId}`)
    }
  }

  // Validate spec mapping
  for (const spec of specData.specifications ?? []) {
    requireFile(`Spec ${spec.id} tlaFile`, spec.tlaFile)
    for (const f of spec.protectedImplementationFiles ?? []) requireFile(`Spec ${spec.id} implementationFile`, f)
    for (const t of spec.conformanceTests ?? []) requireFile(`Spec ${spec.id} conformanceTest`, t)
    for (const gpId of spec.goldenPaths ?? []) {
      if (!gpIds.has(gpId)) errors.push(`[ADR-006] Spec ${spec.id} references unknown golden path: ${gpId}`)
    }
    for (const invId of spec.invariants ?? []) {
      if (!invIds.has(invId)) errors.push(`[ADR-006] Spec ${spec.id} references unknown invariant: ${invId}`)
    }
  }

  // Detect unregistered critical implementations
  const allowlist = new Set(gpData.nonCriticalAllowlist ?? [])
  const criticalFiles = options.criticalFiles ?? discoverCriticalFiles(baseDir)
  const unregisteredCriticalFiles = []
  for (const file of criticalFiles) {
    if (!registeredFiles.has(file) && !allowlist.has(file)) {
      unregisteredCriticalFiles.push(file)
      errors.push(
        `[ADR-002] Unregistered critical implementation: ${file} | Remediation: register under a golden path in verification/registry/goldenPaths.json (or explicitly justify in nonCriticalAllowlist).`,
      )
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    stats: {
      goldenPathCount: gpIds.size,
      invariantCount: invIds.size,
      regressionCount: (regData.regressions ?? []).length,
      specificationCount: (specData.specifications ?? []).length,
      registeredProtectedFiles: registeredFiles.size,
      discoveredCriticalFiles: criticalFiles.length,
      unregisteredCriticalFiles,
    },
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes('--json')
  const result = validateRegistries(defaultRoot)
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    console.log(
      `[PASS] Registry validation succeeded: ${result.stats.goldenPathCount} golden paths, ${result.stats.invariantCount} invariants, ${result.stats.regressionCount} regressions, ${result.stats.specificationCount} formal specs, ${result.stats.discoveredCriticalFiles} critical files verified.`,
    )
  } else {
    console.error(`[FAIL] Registry validation found ${result.errors.length} error(s):`)
    for (const err of result.errors) console.error(`  - ${err}`)
  }
  process.exit(result.ok ? 0 : 1)
}
