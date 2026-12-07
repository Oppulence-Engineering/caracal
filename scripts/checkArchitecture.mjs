#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Mechanically enforces Caracal's core architectural ADRs: module layer boundaries (AST-parsed including multiline imports & Go/Python graph edges), canonical single-source-of-truth symbols (function & arrow declarations), and prohibited unsafe patterns.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { classifyLayer } from './buildDependencyGraph.mjs'

const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function toPosix(p) {
  return p.replaceAll('\\', '/')
}

function walkSourceFiles(dir, out = []) {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === 'dist' || entry === '.git' || entry === '.venv' || entry === 'coverage') continue
    const full = resolve(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) walkSourceFiles(full, out)
    else if (/\.(ts|tsx|mjs|js)$/.test(entry)) out.push(full)
  }
  return out
}

const ALLOWED_TARGET_LAYERS = {
  foundation: new Set(['foundation']),
  protocol: new Set(['foundation', 'protocol']),
  client: new Set(['foundation', 'protocol', 'client']),
  frontend: new Set(['frontend']),
  app: new Set(['foundation', 'protocol', 'client']),
  service: new Set(['foundation', 'protocol', 'client', 'service']),
}

const CANONICAL_SERVER_CORE_SYMBOLS = [
  {
    name: 'ACCOUNT_ASSERTION_HEADER',
    pattern: /(?:export\s+)?(?:const|let|var)\s+ACCOUNT_ASSERTION_HEADER\s*=/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import ACCOUNT_ASSERTION_HEADER from '@caracalai/server-core' instead of re-declaring it.",
  },
  {
    name: 'SYSTEM_ZONE_NAME_PREFIX',
    pattern: /(?:export\s+)?(?:const|let|var)\s+SYSTEM_ZONE_NAME_PREFIX\s*=/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import SYSTEM_ZONE_NAME_PREFIX or isSystemZoneRecord from '@caracalai/server-core'.",
  },
  {
    name: 'SYSTEM_ZONE_SLUG_PREFIX',
    pattern: /(?:export\s+)?(?:const|let|var)\s+SYSTEM_ZONE_SLUG_PREFIX\s*=/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import SYSTEM_ZONE_SLUG_PREFIX or isSystemZoneRecord from '@caracalai/server-core'.",
  },
  {
    name: 'ROUTE_ID_PATTERN',
    pattern: /(?:export\s+)?(?:const|let|var)\s+ROUTE_ID_PATTERN\s*=/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import ROUTE_ID_PATTERN or isValidRouteId from '@caracalai/server-core'.",
  },
  {
    name: 'isValidRouteId',
    pattern: /(?:export\s+)?(?:(?:async\s+)?function\s+isValidRouteId\s*\(|(?:const|let|var)\s+isValidRouteId\s*=)/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import isValidRouteId from '@caracalai/server-core'.",
  },
  {
    name: 'isSystemZoneRecord',
    pattern: /(?:export\s+)?(?:(?:async\s+)?function\s+isSystemZoneRecord\s*\(|(?:const|let|var)\s+isSystemZoneRecord\s*=)/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import isSystemZoneRecord from '@caracalai/server-core'.",
  },
  {
    name: 'isApprovalDecisionPath',
    pattern:
      /(?:export\s+)?(?:(?:async\s+)?function\s+isApprovalDecision(?:Path)?\s*\(|(?:const|let|var)\s+isApprovalDecision(?:Path)?\s*=)/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import isApprovalDecisionPath from '@caracalai/server-core'.",
  },
  {
    name: 'isSecretReadPath',
    pattern: /(?:export\s+)?(?:(?:async\s+)?function\s+isSecretReadPath\s*\(|(?:const|let|var)\s+isSecretReadPath\s*=)/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import isSecretReadPath from '@caracalai/server-core'.",
  },
  {
    name: 'redisMinuteBucket/redisTimeMs',
    pattern:
      /(?:export\s+)?(?:(?:async\s+)?function\s+redis(?:MinuteBucket|TimeMs)\s*\(|(?:const|let|var)\s+redis(?:MinuteBucket|TimeMs)\s*=)/,
    ownerPrefix: 'packages/serverCore/ts/src/',
    remediation: "Import or re-export redisMinuteBucket and redisTimeMs from '@caracalai/server-core'.",
  },
]

const UNSAFE_PATTERNS = [
  {
    adr: 'ADR-007',
    law: 'Parameterized SQL arrays required',
    pattern: /values\.push\(\s*`\{\$\{|@>\s*`\{\$\{/,
    reason: 'Manual PostgreSQL array literal string interpolation causes SQL 22P02 crashes and comma splitting.',
    remediation: 'Pass a native string[] parameter with $N::text[] instead of template brace interpolation.',
  },
  {
    adr: 'ADR-008',
    law: 'Dynamic code evaluation prohibited in production sources',
    pattern: /(?<!\.)\beval\s*\(|\(\s*0\s*,\s*eval\s*\)|\bnew\s+Function\s*\(|(?<![A-Za-z0-9_.$])Function\s*\(\s*['"`]/,
    reason: 'eval(), indirect eval, and Function() introduce arbitrary code execution risks.',
    remediation: 'Use static parsing or structured configuration instead of dynamic evaluation.',
  },
  {
    adr: 'ADR-008',
    law: 'Shell-interpreted child_process spawning prohibited in runtime/server sources',
    pattern: /\bshell\s*:\s*true\b/,
    reason: 'Spawning child processes with shell: true exposes command injection risks.',
    remediation: 'Pass an explicit executable path and argv array with shell: false.',
  },
]

function buildWorkspaceMap(baseDir) {
  const pkgNameToDir = new Map()
  const dirs = []
  const scan = (dir) => {
    if (!existsSync(dir)) return
    for (const entry of readdirSync(dir)) {
      if (entry === 'node_modules' || entry === 'dist' || entry === '.git' || entry === '.venv') continue
      const full = resolve(dir, entry)
      const st = statSync(full)
      if (st.isDirectory()) scan(full)
      else if (entry === 'package.json') {
        const relDir = toPosix(relative(baseDir, dirname(full)))
        try {
          const pkg = JSON.parse(readFileSync(full, 'utf8'))
          if (pkg.name) pkgNameToDir.set(pkg.name, relDir)
          dirs.push(relDir)
        } catch {
          // ignore malformed package.json
        }
      }
    }
  }
  scan(resolve(baseDir, 'packages'))
  scan(resolve(baseDir, 'apps'))
  return { pkgNameToDir, dirs }
}

function ownerWorkspaceOf(relFile, workspaceDirs) {
  let best = null
  for (const dir of workspaceDirs) {
    if (relFile.startsWith(`${dir}/`) && (!best || dir.length > best.length)) {
      best = dir
    }
  }
  return best
}

function lineNumberAt(text, pos) {
  let line = 1
  for (let i = 0; i < pos && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++
  }
  return line
}

export function checkArchitecture(baseDir = defaultRoot, options = {}) {
  const violations = []
  const { pkgNameToDir, dirs } = buildWorkspaceMap(baseDir)

  const targetFiles =
    options.files ??
    [...walkSourceFiles(resolve(baseDir, 'apps')), ...walkSourceFiles(resolve(baseDir, 'packages'))]
      .map((abs) => toPosix(relative(baseDir, abs)))
      .filter((rel) => /\/src\//.test(rel))
      .sort()

  for (const relFile of targetFiles) {
    const absFile = resolve(baseDir, relFile)
    if (!existsSync(absFile)) continue
    const content = readFileSync(absFile, 'utf8')
    const lines = content.split(/\r?\n/)
    const ownerDir = ownerWorkspaceOf(relFile, dirs)
    const ownerLayer = ownerDir ? classifyLayer(ownerDir) : 'other'

    // 1. Check canonical single-source-of-truth symbol duplication (ADR-001)
    if (ownerLayer !== 'frontend') {
      for (const rule of CANONICAL_SERVER_CORE_SYMBOLS) {
        if (relFile.startsWith(rule.ownerPrefix)) continue
        for (let i = 0; i < lines.length; i++) {
          const trimmed = lines[i].trimStart()
          if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue
          if (rule.pattern.test(lines[i])) {
            violations.push({
              adr: 'ADR-001',
              law: `One canonical implementation for ${rule.name}`,
              file: relFile,
              line: i + 1,
              reason: `Duplicate declaration of canonical symbol ${rule.name} outside ${rule.ownerPrefix}.`,
              remediation: rule.remediation,
            })
          }
        }
      }
    }

    // 2. Check unsafe patterns (ADR-007 / ADR-008)
    for (const rule of UNSAFE_PATTERNS) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        if (line.trimStart().startsWith('//') || line.trimStart().startsWith('*')) continue
        if (rule.pattern.test(line)) {
          violations.push({
            adr: rule.adr,
            law: rule.law,
            file: relFile,
            line: i + 1,
            reason: rule.reason,
            remediation: rule.remediation,
          })
        }
      }
    }

    // 3. Check module layer boundaries using TypeScript compiler preProcessFile (handles multiline imports & ignores strings/comments) (ADR-003)
    if (ownerDir && ALLOWED_TARGET_LAYERS[ownerLayer]) {
      const allowed = ALLOWED_TARGET_LAYERS[ownerLayer]
      const pre = ts.preProcessFile(content, true, true)
      for (const imp of pre.importedFiles ?? []) {
        const spec = imp.fileName
        if (!spec) continue
        let targetDir = null
        if (spec.startsWith('@caracalai/')) {
          const pkgName = spec.split('/').slice(0, 2).join('/')
          targetDir = pkgNameToDir.get(pkgName) ?? null
        } else if (spec.startsWith('.')) {
          const resolvedRel = toPosix(relative(baseDir, resolve(dirname(absFile), spec)))
          targetDir = ownerWorkspaceOf(resolvedRel, dirs)
        }
        if (!targetDir || targetDir === ownerDir) continue
        const targetLayer = classifyLayer(targetDir)
        if (!allowed.has(targetLayer)) {
          violations.push({
            adr: 'ADR-003',
            law: 'Explicit architectural module boundaries',
            file: relFile,
            line: lineNumberAt(content, imp.pos ?? 0),
            reason: `Forbidden cross-layer import from ${ownerDir} (layer=${ownerLayer}) to ${targetDir} (layer=${targetLayer}) via "${spec}".`,
            remediation:
              'Move shared functionality down into an allowed lower layer (e.g. @caracalai/core or @caracalai/server-core) and import from there.',
          })
        }
      }
    }
  }

  // 4. Also validate every edge in verification/graph/dependencyGraph.json across TS, Go, and Python (ADR-003)
  if (!options.files) {
    const graphPath = resolve(baseDir, 'verification/graph/dependencyGraph.json')
    if (existsSync(graphPath)) {
      const graph = JSON.parse(readFileSync(graphPath, 'utf8'))
      for (const [modId, mod] of Object.entries(graph.modules ?? {})) {
        const allowed = ALLOWED_TARGET_LAYERS[mod.layer]
        if (!allowed) continue
        for (const dep of mod.directDeps ?? []) {
          const depMod = graph.modules?.[dep]
          if (!depMod) continue
          if (!allowed.has(depMod.layer)) {
            violations.push({
              adr: 'ADR-003',
              law: 'Explicit architectural module boundaries (cross-language graph)',
              file: `${modId}`,
              line: 1,
              reason: `Forbidden dependency graph edge from ${modId} (${mod.language}, layer=${mod.layer}) to ${dep} (${depMod.language}, layer=${depMod.layer}).`,
              remediation: 'Eliminate upward/lateral dependency across layers and regenerate verification/graph/dependencyGraph.json.',
            })
          }
        }
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesChecked: targetFiles.length,
    violations,
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes('--json')
  const result = checkArchitecture(defaultRoot)
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    console.log(`[PASS] Architectural enforcement passed (${result.filesChecked} source files checked, 0 violations).`)
  } else {
    console.error(`[FAIL] Architectural enforcement found ${result.violations.length} violation(s):`)
    for (const v of result.violations) {
      console.error(`  - [${v.adr}] ${v.law} | ${v.file}:${v.line} | ${v.reason} | Remediation: ${v.remediation}`)
    }
  }
  process.exit(result.ok ? 0 : 1)
}
