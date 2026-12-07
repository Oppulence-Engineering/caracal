// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Positive and negative tests verifying anti-weakening checks on coverage floors, mutation baselines, protected tests, CI workflows, .claude/CLAUDE.md, and AGENTS.md.

import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { checkVerificationIntegrity } from '../../../../scripts/checkVerificationIntegrity.mjs'

const root = resolve(import.meta.dirname, '../../../..')

function cloneIntegritySurface() {
  const tmp = mkdtempSync(join(tmpdir(), 'caracal-integrity-'))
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

describe('Verification infrastructure integrity & AGENTS.md preservation (ADR-012)', () => {
  it('passes cleanly on the unmodified repository', () => {
    const res = checkVerificationIntegrity(root)
    expect(res.violations).toEqual([])
    expect(res.ok).toBe(true)
  })

  it('detects lowering vitest.config.ts coverage thresholds even with comment spoofing', () => {
    const tmp = cloneIntegritySurface()
    try {
      const cfgPath = join(tmp, 'vitest.config.ts')
      const original = readFileSync(cfgPath, 'utf8')
      writeFileSync(cfgPath, `// statements: 100\n${original.replace(/statements:\s*\d+/, 'statements: 40')}`)
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Coverage threshold "statements" reduced'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('detects skipping a protected regression test (including skipIf)', () => {
    const tmp = cloneIntegritySurface()
    try {
      const testPath = join(tmp, 'tests/typescript/security/goldenPaths/goldenPathSecurity.test.ts')
      const original = readFileSync(testPath, 'utf8')
      const skipToken = ['it', 'skip'].join('.')
      writeFileSync(testPath, original.replace("it('refuses fallback", `${skipToken}('refuses fallback`))
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Prohibited skipped/only/todo test'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('detects unauthorized CI workflow bypass via comment-out or continue-on-error', () => {
    const tmp = cloneIntegritySurface()
    try {
      const wfPath = join(tmp, '.github/workflows/verification.yml')
      const original = readFileSync(wfPath, 'utf8')
      writeFileSync(wfPath, original.replace('run: node scripts/verifyFormalSpecs.mjs', 'run: echo bypassed # verifyFormalSpecs.mjs'))
      const resComment = checkVerificationIntegrity(tmp)
      expect(resComment.ok).toBe(false)
      expect(resComment.violations.some((v) => v.includes('verifyFormalSpecs.mjs'))).toBe(true)

      writeFileSync(
        wfPath,
        original.replace(
          'run: node scripts/verifyFormalSpecs.mjs',
          'continue-on-error: true\n        run: node scripts/verifyFormalSpecs.mjs',
        ),
      )
      const resContinue = checkVerificationIntegrity(tmp)
      expect(resContinue.ok).toBe(false)
      expect(resContinue.violations.some((v) => v.includes('continue-on-error: true'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('detects weakening per-target mutation floor or deleting registered regressions', () => {
    const tmp = cloneIntegritySurface()
    try {
      const mutPath = join(tmp, 'verification/mutation/targets.json')
      const mut = JSON.parse(readFileSync(mutPath, 'utf8'))
      mut.targets[0].minScore = 10
      writeFileSync(mutPath, JSON.stringify(mut, null, 2))
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('minScore weakened'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('detects removing pre-existing instructions from .claude/CLAUDE.md', () => {
    const tmp = cloneIntegritySurface()
    try {
      writeFileSync(join(tmp, '.claude/CLAUDE.md'), '# CLAUDE.md\n## Mandatory Golden Path Protection and Regression Verification\n')
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Pre-existing .claude/CLAUDE.md instruction removed'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('detects removing mandatory golden path verification instructions or gutting AGENTS.md', () => {
    const tmp = cloneIntegritySurface()
    try {
      const agentsPath = join(tmp, 'AGENTS.md')
      const original = readFileSync(agentsPath, 'utf8')
      writeFileSync(agentsPath, original.replace('### Prohibited Agent Behavior', '### Notes'))
      const res = checkVerificationIntegrity(tmp)
      expect(res.ok).toBe(false)
      expect(res.violations.some((v) => v.includes('Mandatory AGENTS.md instruction missing'))).toBe(true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
