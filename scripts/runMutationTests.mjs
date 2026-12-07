#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Deterministic mutation testing runner that injects realistic security and business-logic defects into protected golden path modules and verifies tests kill them.

import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TARGETS_PATH = resolve(root, 'verification/mutation/targets.json')
const REPORT_PATH = resolve(root, 'verification/mutation/lastReport.json')

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function runVitest(testFiles) {
  const result = spawnSync('npx', ['vitest', 'run', '--bail=1', ...testFiles], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return {
    passed: result.status === 0,
    status: result.status,
    output: `${result.stdout ?? ''}\n${result.stderr ?? ''}`.slice(-1200),
  }
}

export function runMutationSuite(options = {}) {
  const config = JSON.parse(readFileSync(TARGETS_PATH, 'utf8'))
  const filterTarget = options.targetId ?? null
  const targets = filterTarget ? config.targets.filter((t) => t.id === filterTarget) : config.targets

  const moduleReports = []
  let totalMutants = 0
  let totalKilled = 0
  let allPassed = true

  for (const target of targets) {
    const absFile = resolve(root, target.file)
    const original = readFileSync(absFile, 'utf8')
    const originalHash = sha256(original)

    // Verify baseline tests pass before mutating
    const baseline = runVitest(target.testFiles)
    if (!baseline.passed) {
      allPassed = false
      moduleReports.push({
        id: target.id,
        file: target.file,
        goldenPath: target.goldenPath,
        minScore: target.minScore,
        baselinePassed: false,
        killed: 0,
        total: target.mutations.length,
        score: 0,
        survivors: target.mutations.map((m) => ({ id: m.id, description: m.description, reason: 'baseline_failed' })),
      })
      continue
    }

    let killed = 0
    const survivors = []
    const details = []

    for (const mutant of target.mutations) {
      totalMutants++
      if (!original.includes(mutant.find)) {
        allPassed = false
        survivors.push({ id: mutant.id, description: mutant.description, reason: 'pattern_not_found' })
        details.push({ id: mutant.id, status: 'error_pattern_not_found', description: mutant.description })
        continue
      }

      const mutated = original.replace(mutant.find, mutant.replace)
      let testRun
      let restoreMismatch = false
      const cleanupOnSignal = () => {
        try {
          writeFileSync(absFile, original, 'utf8')
        } catch {
          // Best-effort restore on abrupt termination.
        }
        process.exit(130)
      }
      process.once('SIGINT', cleanupOnSignal)
      process.once('SIGTERM', cleanupOnSignal)
      try {
        writeFileSync(absFile, mutated, 'utf8')
        testRun = runVitest(target.testFiles)
      } finally {
        process.off('SIGINT', cleanupOnSignal)
        process.off('SIGTERM', cleanupOnSignal)
        writeFileSync(absFile, original, 'utf8')
        const restoredHash = sha256(readFileSync(absFile, 'utf8'))
        if (restoredHash !== originalHash) {
          restoreMismatch = true
        }
      }
      if (restoreMismatch) {
        throw new Error(`CRITICAL: Failed to restore ${target.file} cleanly after mutation ${mutant.id}`)
      }

      if (!testRun.passed) {
        killed++
        totalKilled++
        details.push({ id: mutant.id, status: 'killed', description: mutant.description })
      } else {
        survivors.push({ id: mutant.id, description: mutant.description, reason: 'survived' })
        details.push({ id: mutant.id, status: 'survived', description: mutant.description })
      }
    }

    const total = target.mutations.length
    const score = total > 0 ? Math.round((killed / total) * 1000) / 10 : 100
    const passed = score >= target.minScore && survivors.every((s) => s.reason !== 'pattern_not_found')
    if (!passed) allPassed = false

    moduleReports.push({
      id: target.id,
      file: target.file,
      goldenPath: target.goldenPath,
      minScore: target.minScore,
      baselinePassed: true,
      killed,
      total,
      score,
      passed,
      survivors,
      details,
    })
  }

  const overallScore = totalMutants > 0 ? Math.round((totalKilled / totalMutants) * 1000) / 10 : 100
  if (overallScore < config.globalMinMutationScore) allPassed = false

  const report = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    ok: allPassed,
    globalMinMutationScore: config.globalMinMutationScore,
    totalMutants,
    totalKilled,
    overallScore,
    modules: moduleReports,
  }

  if (options.writeReport !== false) {
    mkdirSync(dirname(REPORT_PATH), { recursive: true })
    writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
  }
  return report
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  const jsonMode = args.includes('--json')
  const targetIdx = args.indexOf('--target')
  const targetId = targetIdx !== -1 ? args[targetIdx + 1] : null
  const report = runMutationSuite({ targetId })
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    console.log(
      `[${report.ok ? 'PASS' : 'FAIL'}] Mutation Testing: ${report.totalKilled}/${report.totalMutants} killed (${report.overallScore}%, floor=${report.globalMinMutationScore}%)`,
    )
    for (const mod of report.modules) {
      console.log(
        `  - [${mod.passed ? 'PASS' : 'FAIL'}] ${mod.id} (${mod.file}): ${mod.killed}/${mod.total} (${mod.score}%, min=${mod.minScore}%)`,
      )
      for (const s of mod.survivors) {
        console.log(`      SURVIVOR ${s.id} (${s.reason}): ${s.description}`)
      }
    }
  }
  process.exit(report.ok ? 0 : 1)
}
