#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Change-impact analysis engine mapping modified files (direct and transitive) to impacted golden paths, invariants, formal specs, and tiered CI checks.

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function isDocOnly(file) {
  return (
    file.startsWith('docs/') ||
    file.startsWith('playbooks/') ||
    file.startsWith('public/') ||
    file === 'README.md' ||
    file === 'CONTRIBUTING.md' ||
    file === 'NOTICE' ||
    file === 'CITATION.cff' ||
    file.endsWith('/instructions.md')
  )
}

function isVerificationOrBuildInfra(file) {
  return (
    file.startsWith('verification/') ||
    file.startsWith('.github/') ||
    file.startsWith('scripts/') ||
    file === 'AGENTS.md' ||
    file === '.claude/CLAUDE.md' ||
    file === 'package.json' ||
    file === 'pnpm-workspace.yaml' ||
    file === 'pnpm-lock.yaml' ||
    file === 'toolchain.json' ||
    file === 'vitest.config.ts' ||
    file === 'eslint.config.js' ||
    file === 'go.work' ||
    file === 'go.work.sum'
  )
}

function isDatabaseOrInfra(file) {
  return (
    file.startsWith('infra/postgres/') ||
    file.startsWith('infra/redis/') ||
    file.startsWith('infra/docker/') ||
    file.startsWith('infra/helm/')
  )
}

export function analyzeImpact(changedFiles, baseDir = defaultRoot) {
  const gpData = JSON.parse(readFileSync(resolve(baseDir, 'verification/registry/goldenPaths.json'), 'utf8'))
  const specData = JSON.parse(readFileSync(resolve(baseDir, 'verification/formal/specMapping.json'), 'utf8'))
  const graphPath = resolve(baseDir, 'verification/graph/dependencyGraph.json')
  const graph = existsSync(graphPath) ? JSON.parse(readFileSync(graphPath, 'utf8')) : { modules: {} }

  const normalized = [...new Set(changedFiles.map((f) => f.trim().replaceAll('\\', '/')).filter(Boolean))].sort()
  if (normalized.length === 0) {
    return {
      changedFiles: [],
      tier: 0,
      failClosed: false,
      docOnly: true,
      impactedModules: [],
      impactedGoldenPaths: [],
      impactedInvariants: [],
      impactedSpecs: [],
      requiredChecks: ['tier0:registry', 'tier0:architecture', 'tier0:integrity'],
      selectedTests: [],
    }
  }

  const allDocs = normalized.every((f) => isDocOnly(f) && !f.startsWith('docs/adr/') && !f.startsWith('docs/public/schemas/'))
  if (allDocs) {
    return {
      changedFiles: normalized,
      tier: 0,
      failClosed: false,
      docOnly: true,
      impactedModules: [],
      impactedGoldenPaths: [],
      impactedInvariants: [],
      impactedSpecs: [],
      requiredChecks: ['tier0:registry', 'tier0:integrity', 'docs'],
      selectedTests: [],
    }
  }

  const impactedModules = new Set()
  const moduleIds = Object.keys(graph.modules ?? {})
  for (const file of normalized) {
    for (const modId of moduleIds) {
      if (file.startsWith(`${modId}/`)) {
        impactedModules.add(modId)
        for (const dep of graph.modules[modId]?.transitiveDependents ?? []) {
          impactedModules.add(dep)
        }
      }
    }
  }

  const impactedGoldenPaths = new Set()
  const impactedInvariants = new Set()
  const impactedSpecs = new Set()
  const selectedTests = new Set()
  const requiredChecks = new Set(['tier0:registry', 'tier0:architecture', 'tier0:integrity'])

  let tier = 1
  let failClosed = false

  const touchesInfraOrVerification = normalized.some(
    (f) => isVerificationOrBuildInfra(f) || f.startsWith('docs/adr/') || f.startsWith('docs/public/schemas/'),
  )
  const touchesDbOrRuntimeInfra = normalized.some((f) => isDatabaseOrInfra(f))

  if (touchesInfraOrVerification) {
    tier = Math.max(tier, 3)
    failClosed = true
    requiredChecks.add('tier2:formal')
    requiredChecks.add('tier3:full-regression')
  }

  if (touchesDbOrRuntimeInfra) {
    tier = Math.max(tier, 3)
    requiredChecks.add('tier2:migrations')
    requiredChecks.add('tier3:full-regression')
  }

  for (const gp of gpData.goldenPaths ?? []) {
    const directFileSet = new Set([gp.canonicalImplementation, ...(gp.entryPoints ?? []), ...(gp.protectedFiles ?? [])])
    const directHit = normalized.some((f) => directFileSet.has(f))
    const moduleHit = impactedModules.has(gp.owningModule) || (gp.transitiveDependencies ?? []).some((dep) => impactedModules.has(dep))
    const dbHit = touchesDbOrRuntimeInfra && (gp.databaseModels ?? []).length > 0

    if (directHit || moduleHit || dbHit || touchesInfraOrVerification) {
      impactedGoldenPaths.add(gp.id)
      for (const inv of gp.invariants ?? []) impactedInvariants.add(inv)
      for (const ci of gp.requiredCiChecks ?? []) requiredChecks.add(ci)
      for (const layer of ['unit', 'integration', 'contract', 'e2e']) {
        for (const t of gp.tests?.[layer] ?? []) selectedTests.add(t)
      }
      if (directHit || moduleHit) {
        tier = Math.max(tier, 2)
      }
    }
  }

  for (const spec of specData.specifications ?? []) {
    const hit =
      normalized.includes(spec.tlaFile) ||
      spec.protectedImplementationFiles.some((f) => normalized.includes(f)) ||
      spec.goldenPaths.some((gpId) => impactedGoldenPaths.has(gpId))
    if (hit || touchesInfraOrVerification) {
      impactedSpecs.add(spec.id)
      requiredChecks.add('tier2:formal')
      for (const t of spec.conformanceTests ?? []) selectedTests.add(t)
    }
  }

  // Fail closed when changed non-doc files cannot be mapped confidently to any module or golden path
  const unmappedCodeChange = normalized.some(
    (f) => !isDocOnly(f) && !f.startsWith('tests/') && impactedGoldenPaths.size === 0 && impactedModules.size === 0,
  )
  if (unmappedCodeChange) {
    failClosed = true
    tier = Math.max(tier, 3)
    requiredChecks.add('tier2:formal')
    requiredChecks.add('tier3:full-regression')
    for (const gp of gpData.goldenPaths ?? []) impactedGoldenPaths.add(gp.id)
  }

  return {
    changedFiles: normalized,
    tier,
    failClosed,
    docOnly: false,
    impactedModules: [...impactedModules].sort(),
    impactedGoldenPaths: [...impactedGoldenPaths].sort(),
    impactedInvariants: [...impactedInvariants].sort(),
    impactedSpecs: [...impactedSpecs].sort(),
    requiredChecks: [...requiredChecks].sort(),
    selectedTests: [...selectedTests].sort(),
  }
}

function getGitChangedFiles(baseRef) {
  if (baseRef) {
    return execFileSync('git', ['diff', '--no-renames', '--name-only', `${baseRef}...HEAD`], {
      cwd: defaultRoot,
      encoding: 'utf8',
    })
      .split(/\r?\n/)
      .filter(Boolean)
  }
  const combined = [
    ...execFileSync('git', ['diff', '--name-only', 'HEAD'], { cwd: defaultRoot, encoding: 'utf8' }).split(/\r?\n/),
    ...execFileSync('git', ['diff', '--name-only', '--cached'], { cwd: defaultRoot, encoding: 'utf8' }).split(/\r?\n/),
    ...execFileSync('git', ['ls-files', '--others', '--exclude-standard'], { cwd: defaultRoot, encoding: 'utf8' }).split(/\r?\n/),
  ]
  return [...new Set(combined.filter(Boolean))].sort()
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  const jsonMode = args.includes('--json')
  const filesIdx = args.indexOf('--files')
  const baseIdx = args.indexOf('--base')
  let changed = []
  if (filesIdx !== -1 && args[filesIdx + 1]) {
    changed = args[filesIdx + 1].split(',').filter(Boolean)
  } else {
    changed = getGitChangedFiles(baseIdx !== -1 ? args[baseIdx + 1] : undefined)
  }
  const impact = analyzeImpact(changed, defaultRoot)
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(impact, null, 2)}\n`)
  } else {
    console.log(`Change Impact Analysis: Tier ${impact.tier} (docOnly=${impact.docOnly}, failClosed=${impact.failClosed})`)
    console.log(
      `  Changed files (${impact.changedFiles.length}): ${impact.changedFiles.slice(0, 10).join(', ')}${impact.changedFiles.length > 10 ? ' ...' : ''}`,
    )
    console.log(`  Impacted modules (${impact.impactedModules.length}): ${impact.impactedModules.join(', ') || 'none'}`)
    console.log(`  Impacted golden paths (${impact.impactedGoldenPaths.length}): ${impact.impactedGoldenPaths.join(', ') || 'none'}`)
    console.log(`  Impacted specs (${impact.impactedSpecs.length}): ${impact.impactedSpecs.join(', ') || 'none'}`)
    console.log(`  Required checks: ${impact.requiredChecks.join(', ')}`)
  }
}
