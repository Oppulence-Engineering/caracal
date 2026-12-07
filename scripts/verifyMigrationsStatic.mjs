#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Static database migration verifier checking released migration checksum freeze, contiguous sequence numbering, .down.sql pairing, expand-only & lock-safe DDL, approved contract manifests, and RLS coverage across all migrations.

import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function stripSqlComments(sql) {
  return sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ')
}

const DESTRUCTIVE_PATTERNS = [
  { name: 'DROP TABLE', re: /\bDROP\s+TABLE\b/i },
  { name: 'DROP COLUMN', re: /\bDROP\s+COLUMN\b/i },
  { name: 'DROP SCHEMA', re: /\bDROP\s+SCHEMA\b/i },
  { name: 'DROP TYPE', re: /\bDROP\s+TYPE\b/i },
  { name: 'TRUNCATE', re: /\bTRUNCATE\b/i },
  { name: 'RENAME', re: /\bRENAME\s+(?:TABLE|COLUMN|TO)\b/i },
  { name: 'ALTER COLUMN TYPE', re: /\bALTER\s+COLUMN\b[\s\S]{0,80}\bTYPE\b/i },
  { name: 'SET NOT NULL', re: /\bSET\s+NOT\s+NULL\b/i },
  { name: 'UNVALIDATED CHECK CONSTRAINT', re: /\bADD\s+CONSTRAINT\b[\s\S]{0,160}\bCHECK\s*\((?![\s\S]{0,200}\bNOT\s+VALID\b)/i },
  { name: 'UNVALIDATED FOREIGN KEY', re: /\bADD\s+CONSTRAINT\b[\s\S]{0,160}\bFOREIGN\s+KEY\b(?![\s\S]{0,200}\bNOT\s+VALID\b)/i },
  { name: 'ADD COLUMN NOT NULL WITHOUT DEFAULT', re: /\bADD\s+COLUMN\b(?![^;]*\bDEFAULT\b)[^;]*\bNOT\s+NULL\b/i },
  { name: 'NON-CONCURRENT CREATE INDEX', re: /\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)/i },
  { name: 'NON-CONCURRENT DROP INDEX', re: /\bDROP\s+INDEX\s+(?!CONCURRENTLY\b)/i },
]

function loadApprovedContractMigrations(baseDir) {
  const baselinePath = resolve(baseDir, 'verification/integrity/baseline.json')
  if (!existsSync(baselinePath)) return new Set()
  try {
    const baseline = JSON.parse(readFileSync(baselinePath, 'utf8'))
    return new Set(baseline.approvedContractMigrations ?? [])
  } catch {
    return new Set()
  }
}

export function verifyMigrationsStatic(baseDir = defaultRoot) {
  const errors = []
  const warnings = []
  const migDir = resolve(baseDir, 'infra/postgres/migrations')
  if (!existsSync(migDir)) {
    return { ok: false, errors: ['[ADR-007] Missing infra/postgres/migrations directory'], warnings, stats: {} }
  }

  const files = readdirSync(migDir).sort()
  const upFiles = files.filter((f) => f.endsWith('.up.sql'))
  const downFiles = files.filter((f) => f.endsWith('.down.sql'))
  const downSet = new Set(downFiles)
  const approvedContracts = loadApprovedContractMigrations(baseDir)

  // 1. Verify released.sha256 checksum freeze
  const releasedPath = resolve(migDir, 'released.sha256')
  const frozenFiles = new Set()
  if (!existsSync(releasedPath)) {
    errors.push('[ADR-007] Missing infra/postgres/migrations/released.sha256 freeze manifest')
  } else {
    const lines = readFileSync(releasedPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
    for (const line of lines) {
      const match = line.match(/^([a-f0-9]{64})\s+\*?(.+)$/)
      if (!match) {
        errors.push(`[ADR-007] Malformed released.sha256 entry: ${line}`)
        continue
      }
      const [, expectedHash, filename] = match
      frozenFiles.add(filename)
      const abs = resolve(migDir, filename)
      if (!existsSync(abs)) {
        errors.push(`[ADR-007] Frozen migration deleted: ${filename}`)
        continue
      }
      const actualHash = createHash('sha256').update(readFileSync(abs)).digest('hex')
      if (actualHash !== expectedHash) {
        errors.push(`[ADR-007] Frozen migration tampered (${filename}): expected ${expectedHash}, got ${actualHash}`)
      }
    }
  }

  // 2. Verify contiguous sequential numbering, paired .down.sql files, and expand-only / lock-safe DDL
  const seenPrefixes = new Set()
  const sequenceNums = []
  const allRlsEnabled = new Set()
  const allZoneTables = new Set()

  for (const up of upFiles) {
    const match = up.match(/^(\d{4})_([a-z0-9_]+)\.up\.sql$/)
    if (!match) {
      errors.push(`[ADR-007] Invalid migration filename format: ${up}`)
      continue
    }
    const prefix = match[1]
    const seqNum = Number(prefix)
    if (seenPrefixes.has(prefix)) {
      errors.push(`[ADR-007] Duplicate migration sequence prefix: ${prefix}`)
    }
    seenPrefixes.add(prefix)
    sequenceNums.push({ seqNum, up })

    const expectedDown = up.replace(/\.up\.sql$/, '.down.sql')
    if (!downSet.has(expectedDown)) {
      errors.push(`[ADR-007] Missing paired down migration file: ${expectedDown}`)
    }

    const raw = readFileSync(resolve(migDir, up), 'utf8')
    const stripped = stripSqlComments(raw)
    const isBaseline = prefix === '0001'
    const isFrozenExisting = frozenFiles.has(up)
    const isContractPhase = /--\s*caracal:phase\s+contract\b/i.test(raw)

    if (isContractPhase && !approvedContracts.has(up)) {
      errors.push(
        `[ADR-007] Unapproved contract-phase migration ${up}: destructive DDL cannot self-approve via comment; add ${up} to verification/integrity/baseline.json approvedContractMigrations with CODEOWNERS review.`,
      )
    }

    const hasBoundedLockTimeout = /\bSET\s+LOCAL\s+lock_timeout\s*=/i.test(stripped)
    if (!isBaseline && !isFrozenExisting && !(isContractPhase && approvedContracts.has(up))) {
      for (const rule of DESTRUCTIVE_PATTERNS) {
        if (hasBoundedLockTimeout && (rule.name === 'NON-CONCURRENT CREATE INDEX' || rule.name === 'NON-CONCURRENT DROP INDEX')) {
          continue
        }
        if (rule.re.test(stripped)) {
          errors.push(
            `[ADR-007] Unsafe or locking DDL (${rule.name}) in expand-only migration ${up} | Remediation: use expand-only / CONCURRENTLY / SET LOCAL lock_timeout / NOT VALID DDL or get CODEOWNERS approval in approvedContractMigrations.`,
          )
        }
      }
    }

    // Track RLS coverage across ALL migrations (0001..N)
    for (const m of raw.matchAll(/ALTER\s+TABLE\s+(?:public\.)?([a-z_][a-z0-9_]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi)) {
      allRlsEnabled.add(m[1])
    }
    const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)\s*\(([\s\S]*?)\)\s*(?:PARTITION|;)/gi
    for (const m of raw.matchAll(createTableRe)) {
      const table = m[1]
      const body = m[2]
      if (/\bzone_id\b/.test(body) && !table.endsWith('outbox')) {
        allZoneTables.add(table)
      }
    }
  }

  sequenceNums.sort((a, b) => a.seqNum - b.seqNum)
  for (let i = 0; i < sequenceNums.length; i++) {
    const expectedSeq = i + 1
    if (sequenceNums[i].seqNum !== expectedSeq) {
      errors.push(
        `[ADR-007] Non-contiguous migration sequence: expected ${String(expectedSeq).padStart(4, '0')}_*.up.sql, found ${sequenceNums[i].up}`,
      )
      break
    }
  }

  const rlsMissingTables = [...allZoneTables].filter((t) => !allRlsEnabled.has(t)).sort()
  if (rlsMissingTables.length > 0) {
    warnings.push(
      `[RISK-017] Zone-scoped tables currently lacking RLS (tracked for future forward migration): ${rlsMissingTables.join(', ')}`,
    )
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    stats: {
      upMigrations: upFiles.length,
      downMigrations: downFiles.length,
      frozenMigrations: frozenFiles.size,
      rlsMissingTables,
    },
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes('--json')
  const result = verifyMigrationsStatic(defaultRoot)
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    console.log(
      `[PASS] Static migration verification passed (${result.stats.upMigrations} up migrations, ${result.stats.frozenMigrations} frozen checksums verified).`,
    )
    for (const w of result.warnings) console.log(`  [WARN] ${w}`)
  } else {
    console.error(`[FAIL] Static migration verification failed (${result.errors.length} error(s)):`)
    for (const e of result.errors) console.error(`  - ${e}`)
  }
  process.exit(result.ok ? 0 : 1)
}
