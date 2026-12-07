// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Positive and negative tests for executable architectural ADR enforcement (module boundaries, canonical symbols, and unsafe patterns).

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { checkArchitecture } from '../../../../scripts/checkArchitecture.mjs'

const root = resolve(import.meta.dirname, '../../../..')

function makeFixtureRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'caracal-arch-'))
  mkdirSync(join(dir, 'packages/core/ts/src'), { recursive: true })
  mkdirSync(join(dir, 'packages/sdk/ts/src'), { recursive: true })
  mkdirSync(join(dir, 'packages/serverCore/ts/src'), { recursive: true })
  mkdirSync(join(dir, 'apps/api/src'), { recursive: true })
  writeFileSync(join(dir, 'packages/core/ts/package.json'), JSON.stringify({ name: '@caracalai/core' }))
  writeFileSync(join(dir, 'packages/sdk/ts/package.json'), JSON.stringify({ name: '@caracalai/sdk' }))
  writeFileSync(join(dir, 'packages/serverCore/ts/package.json'), JSON.stringify({ name: '@caracalai/server-core' }))
  writeFileSync(join(dir, 'apps/api/package.json'), JSON.stringify({ name: '@caracalai/api' }))
  return dir
}

describe('Executable architectural enforcement (ADR-001, ADR-003, ADR-007, ADR-008)', () => {
  it('passes cleanly on the real Caracal repository with zero violations', () => {
    const res = checkArchitecture(root)
    expect(res.violations).toEqual([])
    expect(res.ok).toBe(true)
    expect(res.filesChecked).toBeGreaterThan(200)
  })

  it('detects duplicate canonical symbol declarations outside @caracalai/server-core (ADR-001)', () => {
    const dir = makeFixtureRepo()
    try {
      writeFileSync(
        join(dir, 'apps/api/src/dup.ts'),
        `const ACCOUNT_ASSERTION_HEADER = 'x-caracal-account'\nexport function redisMinuteBucket() { return 0 }\n`,
      )
      const res = checkArchitecture(dir)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.adr === 'ADR-001' && v.reason.includes('ACCOUNT_ASSERTION_HEADER'))).toBe(true)
      expect(res.violations.some((v) => v.adr === 'ADR-001' && v.reason.includes('redisMinuteBucket'))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects forbidden upward cross-layer imports from foundation to client layer (ADR-003)', () => {
    const dir = makeFixtureRepo()
    try {
      writeFileSync(join(dir, 'packages/core/ts/src/badImport.ts'), `import { Caracal } from '@caracalai/sdk'\nexport { Caracal }\n`)
      const res = checkArchitecture(dir)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.adr === 'ADR-003' && v.reason.includes('Forbidden cross-layer import'))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects SQL array literal interpolation, eval(), and shell: true (ADR-007 & ADR-008)', () => {
    const dir = makeFixtureRepo()
    try {
      writeFileSync(
        join(dir, 'apps/api/src/unsafe.ts'),
        `values.push(\`{\${label}}\`)\nconst x = eval('1+1')\nspawn('sh', ['-c', 'ls'], { shell: true })\n`,
      )
      const res = checkArchitecture(dir)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.adr === 'ADR-007' && v.law.includes('SQL arrays'))).toBe(true)
      expect(res.violations.some((v) => v.adr === 'ADR-008' && v.law.includes('Dynamic code evaluation'))).toBe(true)
      expect(res.violations.some((v) => v.adr === 'ADR-008' && v.law.includes('Shell-interpreted'))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
