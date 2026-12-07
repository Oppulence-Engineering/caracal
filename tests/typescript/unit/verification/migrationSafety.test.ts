// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Positive and negative tests for static database migration safety verification (freeze checksums, expand-only DDL rules, and destructive operation detection).

import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { verifyMigrationsStatic } from '../../../../scripts/verifyMigrationsStatic.mjs'

const root = resolve(import.meta.dirname, '../../../..')

function cloneMigrationsDir() {
  const tmp = mkdtempSync(join(tmpdir(), 'caracal-mig-'))
  mkdirSync(join(tmp, 'infra/postgres'), { recursive: true })
  cpSync(resolve(root, 'infra/postgres/migrations'), join(tmp, 'infra/postgres/migrations'), { recursive: true })
  return tmp
}

describe('Database & migration static verification (ADR-007)', () => {
  it('passes on the real repository migrations and frozen checksums', () => {
    const res = verifyMigrationsStatic(root)
    expect(res.errors).toEqual([])
    expect(res.ok).toBe(true)
    expect(res.stats.frozenMigrations).toBeGreaterThanOrEqual(6)
    expect(res.stats.upMigrations).toBeGreaterThanOrEqual(4)
  })

  it('rejects destructive DROP TABLE or DROP COLUMN in an expand-only migration', () => {
    const tmp = cloneMigrationsDir()
    try {
      writeFileSync(
        join(tmp, 'infra/postgres/migrations/0005_unsafe_drop.up.sql'),
        'ALTER TABLE public.zones DROP COLUMN owner_account_id;\nDROP TABLE public.workloads;\n',
      )
      const res = verifyMigrationsStatic(tmp)
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('DROP COLUMN'))).toBe(true)
      expect(res.errors.some((e) => e.includes('DROP TABLE'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('rejects tampering with a frozen released migration file', () => {
    const tmp = cloneMigrationsDir()
    try {
      writeFileSync(join(tmp, 'infra/postgres/migrations/0002_approval_hardening.up.sql'), '-- tampered\n')
      const res = verifyMigrationsStatic(tmp)
      expect(res.ok).toBe(false)
      expect(res.errors.some((e) => e.includes('Frozen migration tampered'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('permits destructive DDL only when tagged with -- caracal:phase contract AND listed in approvedContractMigrations', () => {
    const tmp = cloneMigrationsDir()
    try {
      writeFileSync(
        join(tmp, 'infra/postgres/migrations/0005_contract_cleanup.up.sql'),
        '-- caracal:phase contract\nALTER TABLE public.zones DROP COLUMN legacy_unused_col;\n',
      )
      writeFileSync(join(tmp, 'infra/postgres/migrations/0005_contract_cleanup.down.sql'), '-- down\n')

      // Self-declared contract comment without baseline approval must fail
      const unapproved = verifyMigrationsStatic(tmp)
      expect(unapproved.ok).toBe(false)
      expect(unapproved.errors.some((e) => e.includes('Unapproved contract-phase migration'))).toBe(true)

      // Once explicitly approved in verification/integrity/baseline.json, it passes
      mkdirSync(join(tmp, 'verification/integrity'), { recursive: true })
      writeFileSync(
        join(tmp, 'verification/integrity/baseline.json'),
        JSON.stringify({ approvedContractMigrations: ['0005_contract_cleanup.up.sql'] }),
      )
      const approved = verifyMigrationsStatic(tmp)
      expect(approved.ok).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
