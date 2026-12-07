#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Detects unauthorized weakening of verification infrastructure, thresholds, registries, tests, CI workflows (YAML-parsed), AGENTS.md, .claude/CLAUDE.md, and .claude/rules/.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import YAML from 'yaml'

const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function toPosix(p) {
  return p.replaceAll('\\', '/')
}

function stripJsComments(code) {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, code)
  let out = ''
  let token = scanner.scan()
  while (token !== ts.SyntaxKind.EndOfFileToken) {
    if (token !== ts.SyntaxKind.SingleLineCommentTrivia && token !== ts.SyntaxKind.MultiLineCommentTrivia) {
      out += scanner.getTokenText()
    } else {
      out += ' '
    }
    token = scanner.scan()
  }
  return out
}

function stripShellComments(cmd) {
  return String(cmd ?? '')
    .split(/\r?\n/)
    .map((line) => line.replace(/(^|\s)#.*$/, '').trim())
    .filter(Boolean)
    .join('\n')
}

function walkTests(dir, out = []) {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir)) {
    const full = resolve(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) walkTests(full, out)
    else if (/\.(test|spec)\.(ts|tsx|js|mjs)$|_test\.go$|^test_.*\.py$/.test(entry)) out.push(full)
  }
  return out
}

function collectRegisteredTestFiles(baseDir) {
  const files = new Set()
  const add = (rel) => {
    if (typeof rel !== 'string' || !rel.trim()) return
    const abs = resolve(baseDir, rel)
    if (existsSync(abs) && statSync(abs).isFile()) files.add(abs)
  }
  const readJson = (rel) => {
    const abs = resolve(baseDir, rel)
    if (!existsSync(abs)) return null
    try {
      return JSON.parse(readFileSync(abs, 'utf8'))
    } catch {
      return null
    }
  }
  const gp = readJson('verification/registry/goldenPaths.json')
  for (const item of gp?.goldenPaths ?? []) {
    for (const layer of ['unit', 'integration', 'contract', 'e2e']) {
      for (const f of item.tests?.[layer] ?? []) add(f)
    }
  }
  const inv = readJson('verification/registry/invariants.json')
  for (const item of inv?.invariants ?? []) {
    for (const f of item.positiveTests ?? []) add(f)
    for (const f of item.negativeTests ?? []) add(f)
  }
  const reg = readJson('verification/registry/regressions.json')
  for (const item of reg?.regressions ?? []) {
    for (const f of item.regressionTests ?? []) add(f)
  }
  return files
}

export function checkVerificationIntegrity(baseDir = defaultRoot) {
  const violations = []
  const baselinePath = resolve(baseDir, 'verification/integrity/baseline.json')
  if (!existsSync(baselinePath)) {
    return {
      ok: false,
      violations: ['[ADR-012] Missing verification/integrity/baseline.json'],
    }
  }
  const baseline = JSON.parse(readFileSync(baselinePath, 'utf8'))

  // 1. Protected files existence
  for (const file of baseline.protectedFiles ?? []) {
    if (!existsSync(resolve(baseDir, file))) {
      violations.push(`[ADR-012] Protected verification file missing or deleted: ${file}`)
    }
  }

  // 2. Vitest coverage floors (strip comments via TypeScript lexer & parse actual thresholds block)
  const vitestPath = resolve(baseDir, 'vitest.config.ts')
  if (existsSync(vitestPath)) {
    const vitestCfg = stripJsComments(readFileSync(vitestPath, 'utf8'))
    const thresholdsMatch = vitestCfg.match(/\bthresholds\s*:\s*\{([\s\S]*?)\}/)
    if (!thresholdsMatch) {
      violations.push('[ADR-012] Coverage thresholds block removed from vitest.config.ts')
    } else {
      const block = thresholdsMatch[1]
      for (const [metric, minVal] of Object.entries(baseline.minVitestCoverage ?? {})) {
        const matches = [...block.matchAll(new RegExp(`\\b${metric}\\s*:\\s*(\\d+(?:\\.\\d+)?)`, 'g'))]
        if (matches.length === 0) {
          violations.push(`[ADR-012] Coverage threshold "${metric}" removed from vitest.config.ts (min=${minVal})`)
        } else {
          const actualVal = Number(matches[matches.length - 1][1])
          if (actualVal < minVal) {
            violations.push(`[ADR-012] Coverage threshold "${metric}" reduced in vitest.config.ts: ${actualVal} < baseline ${minVal}`)
          }
        }
      }
    }
  }

  // 3. Registry minimum counts & nonCriticalAllowlist ceiling
  const countChecks = [
    ['goldenPaths', 'verification/registry/goldenPaths.json', (d) => (d.goldenPaths ?? []).length],
    ['invariants', 'verification/registry/invariants.json', (d) => (d.invariants ?? []).length],
    ['regressions', 'verification/registry/regressions.json', (d) => (d.regressions ?? []).length],
    ['formalSpecs', 'verification/formal/specMapping.json', (d) => (d.specifications ?? []).length],
    ['mutationTargets', 'verification/mutation/targets.json', (d) => (d.targets ?? []).length],
    ['performanceBudgets', 'verification/performance/budgets.json', (d) => (d.budgets ?? []).length],
  ]
  for (const [key, relPath, getter] of countChecks) {
    const abs = resolve(baseDir, relPath)
    if (!existsSync(abs)) continue
    const data = JSON.parse(readFileSync(abs, 'utf8'))
    const actual = getter(data)
    const expected = baseline.minRegistryCounts?.[key] ?? 0
    if (actual < expected) {
      violations.push(`[ADR-012] Protected registry "${key}" count reduced in ${relPath}: ${actual} < baseline ${expected}`)
    }
    if (key === 'goldenPaths' && typeof baseline.maxNonCriticalAllowlistSize === 'number') {
      const allowlistSize = (data.nonCriticalAllowlist ?? []).length
      if (allowlistSize > baseline.maxNonCriticalAllowlistSize) {
        violations.push(
          `[ADR-012] nonCriticalAllowlist expanded beyond baseline cap in ${relPath}: ${allowlistSize} > ${baseline.maxNonCriticalAllowlistSize}`,
        )
      }
    }
  }

  // 4. ADR count
  const adrDir = resolve(baseDir, 'docs/adr')
  if (existsSync(adrDir)) {
    const adrCount = readdirSync(adrDir).filter((f) => /^ADR-\d{3}\.md$/.test(f)).length
    if (adrCount < (baseline.minRegistryCounts?.adrs ?? 0)) {
      violations.push(`[ADR-012] Core ADR count reduced in docs/adr/: ${adrCount} < baseline ${baseline.minRegistryCounts.adrs}`)
    }
  }

  // 5. Mutation threshold floor (global, per-target, and total mutant count)
  const mutPath = resolve(baseDir, 'verification/mutation/targets.json')
  if (existsSync(mutPath)) {
    const mut = JSON.parse(readFileSync(mutPath, 'utf8'))
    if ((mut.globalMinMutationScore ?? 0) < (baseline.minGlobalMutationScore ?? 90)) {
      violations.push(
        `[ADR-012] Global mutation score floor weakened: ${mut.globalMinMutationScore} < baseline ${baseline.minGlobalMutationScore}`,
      )
    }
    const minTargetScore = baseline.minTargetMutationScore ?? 90
    let totalMutations = 0
    for (const target of mut.targets ?? []) {
      const mCount = (target.mutations ?? []).length
      totalMutations += mCount
      if ((target.minScore ?? 0) < minTargetScore) {
        violations.push(`[ADR-012] Mutation target ${target.id} minScore weakened: ${target.minScore} < baseline ${minTargetScore}`)
      }
      if (mCount === 0) {
        violations.push(`[ADR-012] Mutation target ${target.id} has 0 mutations`)
      }
    }
    if (typeof baseline.minTotalMutations === 'number' && totalMutations < baseline.minTotalMutations) {
      violations.push(`[ADR-012] Total registered mutations reduced: ${totalMutations} < baseline ${baseline.minTotalMutations}`)
    }
  }

  // 6. Performance budget ceilings
  const perfPath = resolve(baseDir, 'verification/performance/budgets.json')
  if (existsSync(perfPath)) {
    const perf = JSON.parse(readFileSync(perfPath, 'utf8'))
    const byId = new Map((perf.budgets ?? []).map((b) => [b.id, b]))
    for (const [id, maxAllowed] of Object.entries(baseline.maxPerformanceP95Ms ?? {})) {
      const entry = byId.get(id)
      if (!entry) {
        violations.push(`[ADR-012] Performance budget ${id} removed from verification/performance/budgets.json`)
      } else if (entry.maxP95Ms > maxAllowed) {
        violations.push(`[ADR-012] Performance budget ${id} loosened: maxP95Ms=${entry.maxP95Ms} > baseline ${maxAllowed}`)
      }
    }
  }

  // 7. Scan ALL protected test directories AND every test file registered in goldenPaths/invariants/regressions
  const tsForbiddenPatterns = [
    {
      name: 'skipped/only/todo test',
      re: /\b(?:it|test|describe)\.(?:skip|only|todo)\s*\(|\bx(?:it|describe)\s*\(|\b(?:it|test|describe)\.skipIf\s*\((?!\s*process\.platform\s*===\s*['"]win32['"]\s*\))/,
    },
    { name: 'lint suppression', re: /eslint-disable(?!-next-line\s+@typescript-eslint\/no-explicit-any)/ },
    { name: 'type suppression', re: /@ts-ignore|@ts-nocheck|@ts-expect-error/ },
  ]
  const goForbiddenPatterns = [{ name: 'skipped Go test', re: /\bt\.Skip(?:f|Now)?\s*\(/ }]
  const pyForbiddenPatterns = [{ name: 'skipped Python test', re: /@(?:pytest\.mark\.skip|unittest\.skip)/ }]

  const testFilesToScan = collectRegisteredTestFiles(baseDir)
  for (const relDir of baseline.protectedTestDirectories ?? []) {
    for (const absTest of walkTests(resolve(baseDir, relDir))) {
      testFilesToScan.add(absTest)
    }
  }

  for (const absTest of [...testFilesToScan].sort()) {
    const rel = toPosix(relative(baseDir, absTest))
    const text = readFileSync(absTest, 'utf8')
    const lines = text.split(/\r?\n/)
    const isGo = rel.endsWith('.go')
    const isPy = rel.endsWith('.py')
    const isVitestFile = /\.(test|spec)\.(ts|tsx|js|mjs)$/.test(rel)
    const rules = isGo ? goForbiddenPatterns : isPy ? pyForbiddenPatterns : tsForbiddenPatterns

    for (const rule of rules) {
      for (let i = 0; i < lines.length; i++) {
        if (rule.re.test(lines[i])) {
          // Live external-infra Go suites explicitly gate on environment variables (os.Getenv)
          if (
            isGo &&
            (rel.startsWith('tests/go/e2e/') ||
              rel.startsWith('tests/go/integration/') ||
              rel.endsWith('sts_deployment_test.go') ||
              rel.includes('live_test.go')) &&
            lines.slice(Math.max(0, i - 3), i + 1).some((l) => l.includes('os.Getenv') || l.includes('LIVE_') || l.includes('CARACAL_'))
          ) {
            continue
          }
          violations.push(`[ADR-012] Prohibited ${rule.name} in protected test ${rel}:${i + 1}`)
        }
      }
    }

    if (isVitestFile) {
      const hasTestCall = /\b(?:it|test)(?:\.each)?\s*\(/.test(text)
      const hasAssertion = /\bexpect\s*\(|\bassert\b/.test(text)
      if (hasTestCall && !hasAssertion) {
        violations.push(`[ADR-012] Assertion-less protected test file detected: ${rel}`)
      }
    }
  }

  // 8. Verify .claude/CLAUDE.md preserves all pre-existing instructions verbatim
  const claudePath = resolve(baseDir, '.claude/CLAUDE.md')
  if (existsSync(claudePath)) {
    const claudeContent = readFileSync(claudePath, 'utf8')
    for (const preservedLine of baseline.claudeMdPreservedLines ?? []) {
      if (!claudeContent.includes(preservedLine)) {
        violations.push(`[ADR-012] Pre-existing .claude/CLAUDE.md instruction removed or altered: "${preservedLine.slice(0, 80)}"`)
      }
    }
  }

  // 9. Verify AGENTS.md preserves mandatory verification section, required directives, and minimum completeness floor
  const agentsPath = resolve(baseDir, 'AGENTS.md')
  if (existsSync(agentsPath)) {
    const agentsContent = readFileSync(agentsPath, 'utf8')
    if (typeof baseline.minAgentsMdBytes === 'number' && Buffer.byteLength(agentsContent, 'utf8') < baseline.minAgentsMdBytes) {
      violations.push(
        `[ADR-012] AGENTS.md shortened below baseline floor: ${Buffer.byteLength(agentsContent, 'utf8')} bytes < ${baseline.minAgentsMdBytes} bytes`,
      )
    }
    for (const required of baseline.agentsMdRequiredSections ?? []) {
      if (!agentsContent.includes(required)) {
        violations.push(`[ADR-012] Mandatory AGENTS.md instruction missing or removed: "${required}"`)
      }
    }
  }

  // 10. Parse CI workflows as YAML and verify active (uncommented) run commands with continue-on-error forbidden
  for (const [workflowRel, snippets] of Object.entries(baseline.requiredWorkflowSnippets ?? {})) {
    const wfAbs = resolve(baseDir, workflowRel)
    if (!existsSync(wfAbs)) {
      violations.push(`[ADR-012] Required CI verification workflow missing: ${workflowRel}`)
      continue
    }
    let parsed
    try {
      parsed = YAML.parse(readFileSync(wfAbs, 'utf8'))
    } catch (err) {
      violations.push(`[ADR-012] Failed to parse CI workflow YAML ${workflowRel}: ${err.message}`)
      continue
    }
    const activeRuns = []
    for (const [jobName, job] of Object.entries(parsed?.jobs ?? {})) {
      if (!job || typeof job !== 'object') continue
      const jobContinue = job['continue-on-error'] === true
      for (const step of job.steps ?? []) {
        if (!step || typeof step !== 'object' || typeof step.run !== 'string') continue
        const stepContinue = step['continue-on-error'] === true
        const cleanedRun = stripShellComments(step.run)
        if (jobContinue || stepContinue) {
          for (const snippet of snippets) {
            if (cleanedRun.includes(snippet)) {
              violations.push(`[ADR-012] Protected CI check "${snippet}" in ${workflowRel} (job ${jobName}) has continue-on-error: true`)
            }
          }
          continue
        }
        activeRuns.push(cleanedRun)
      }
    }
    const combinedActive = activeRuns.join('\n')
    for (const snippet of snippets) {
      if (!combinedActive.includes(snippet)) {
        violations.push(`[ADR-012] Required active CI verification command "${snippet}" missing or commented out in ${workflowRel}`)
      }
    }
  }

  return {
    ok: violations.length === 0,
    violations,
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes('--json')
  const result = checkVerificationIntegrity(defaultRoot)
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    console.log('[PASS] Verification infrastructure integrity checks passed (0 weakenings or tampering detected).')
  } else {
    console.error(`[FAIL] Verification integrity check failed (${result.violations.length} violation(s)):`)
    for (const v of result.violations) console.error(`  - ${v}`)
  }
  process.exit(result.ok ? 0 : 1)
}
