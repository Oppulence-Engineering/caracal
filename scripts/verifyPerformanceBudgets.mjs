#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Measures real production golden path hot-path latency and memory against stable budgets in verification/performance/budgets.json.

import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { fileURLToPath } from 'node:url'
import {
  isApprovalDecisionPath,
  isSecretReadPath,
  isSystemZoneRecord,
  isValidRouteId,
  signAccountAssertion,
  verifyAccountAssertion,
} from '../packages/serverCore/ts/dist/index.js'
import { authenticate } from '../packages/verify/ts/dist/authenticate.js'
import { InMemoryRevocationStore } from '../packages/revocation/ts/dist/inmem.js'
import { analyzeImpact } from './changeImpact.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BUDGETS_PATH = resolve(root, 'verification/performance/budgets.json')
const REPORT_PATH = resolve(root, 'verification/performance/lastReport.json')

function percentile(sorted, p) {
  if (sorted.length === 0) return 0
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)
  return Math.round(sorted[idx] * 1000) / 1000
}

function busyWaitMs(ms) {
  if (ms <= 0) return
  const end = performance.now() + ms
  while (performance.now() < end) {
    // deliberate synthetic regression delay for acceptance testing
  }
}

async function measure(iterations, fn, injectDelayMs = 0) {
  // Warm-up
  for (let i = 0; i < Math.min(15, iterations); i++) await fn()
  const heapBefore = process.memoryUsage().heapUsed
  const samples = []
  for (let i = 0; i < iterations; i++) {
    const start = performance.now()
    await fn()
    busyWaitMs(injectDelayMs)
    samples.push(performance.now() - start)
  }
  const heapAfter = process.memoryUsage().heapUsed
  samples.sort((a, b) => a - b)
  return {
    p50Ms: percentile(samples, 50),
    p95Ms: percentile(samples, 95),
    p99Ms: percentile(samples, 99),
    heapDeltaMb: Math.round(((heapAfter - heapBefore) / (1024 * 1024)) * 100) / 100,
  }
}

export async function runPerformanceBudgets(options = {}) {
  const { validateAuthzPolicy } = await import('../apps/api/dist/rego.js')
  const { requestDigest } = await import('../apps/coordinator/dist/idempotency.js')
  const { resolveAccess } = await import('../apps/auth/src/allowlist.ts')
  const config = JSON.parse(readFileSync(BUDGETS_PATH, 'utf8'))
  const injectDelayMs = Number(options.injectDelayMs ?? 0)
  const injectTarget = options.injectTarget ?? null

  const tmpDir = mkdtempSync(join(tmpdir(), 'caracal-perf-'))
  const allowlistFile = join(tmpDir, 'allowlist.json')
  writeFileSync(
    allowlistFile,
    JSON.stringify({ emails: { 'richard.hendricks@piedpiper.example': 'active', '@piedpiper.example': 'active' } }),
  )

  // Local ephemeral JWKS server so PERF-MANDATE-VERIFY benchmarks real @caracalai/verify authenticate()
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const kid = 'perf-es256-key-1'
  const zoneId = 'zone-perf'
  const audience = 'resource://pipernet'
  const publicJwk = {
    ...pair.publicKey.export({ format: 'jwk' }),
    kid,
    use: 'sig',
    alg: 'ES256',
  }
  const jwksServer = createServer((req, res) => {
    if (req.url?.includes('jwks.json')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ keys: [publicJwk] }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise((resolveListen) => jwksServer.listen(0, '127.0.0.1', resolveListen))
  const addr = jwksServer.address()
  const jwksUrl = `http://127.0.0.1:${addr.port}`

  const nowSec = Math.floor(Date.now() / 1000)
  const encHeader = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })).toString('base64url')
  const encPayload = Buffer.from(
    JSON.stringify({
      iss: jwksUrl,
      aud: audience,
      iat: nowSec,
      exp: nowSec + 600,
      sub: 'user:richard.hendricks@piedpiper.example',
      zone_id: zoneId,
      client_id: 'app-anton',
      sid: 'ar-1',
      root_sid: 'ar-root',
      use: 'resource',
      sub_type: 'user',
      jti: 'jti-perf-1',
      scope: 'read',
      delegation_graph_epoch: 1,
    }),
  ).toString('base64url')
  const sig = sign('sha256', Buffer.from(`${encHeader}.${encPayload}`, 'utf8'), {
    key: pair.privateKey,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url')
  const signedMandate = `${encHeader}.${encPayload}.${sig}`
  const revStore = new InMemoryRevocationStore()
  revStore.markDelegationEpoch(zoneId, 1)

  const sampleRego = `# caracal:data-document
package caracal.authz

app_ids := {"anton", "fiona"}
grants := {
  "resource://pipernet": ["read", "write"],
  "resource://piperchat": ["read"]
}
confinement := {"max_hops": 3}
`
  const samplePayload = {
    source_session_id: 'sess-001',
    target_session_id: 'sess-002',
    scopes: ['read', 'write', 'audit:read'],
    constraints: { max_hops: 3, ttl_seconds: 300, resources: ['resource://pipernet', 'resource://piperchat'] },
  }
  const adminSecret = 'perf-test-admin-secret-0123456789abcdef'

  const workloads = {
    'PERF-ALLOWLIST-RESOLVE': () =>
      resolveAccess('Richard.Hendricks@PiedPiper.example', {
        operatorAllowlistEnv: '',
        operatorAllowlistFile: allowlistFile,
        openRegistration: false,
      }),
    'PERF-ACCOUNT-ASSERTION': () => {
      const now = 1_800_000_000
      const token = signAccountAssertion(adminSecret, 'acct-richard', now + 60)
      return verifyAccountAssertion(adminSecret, token, now)
    },
    'PERF-REGO-VALIDATE': () => validateAuthzPolicy(sampleRego),
    'PERF-IDEMPOTENCY-DIGEST': () => requestDigest(samplePayload),
    'PERF-ROUTE-VALIDATION': () => {
      isValidRouteId('zone-pied-piper-prod')
      isSystemZoneRecord({ name: 'caracal.sys/control', slug: 'caracal-sys-control' })
      isApprovalDecisionPath('POST', '/v1/zones/z1/approvals/a1/approve')
      isSecretReadPath('GET', '/v1/zones/z1/applications/app1/client-secret')
      return analyzeImpact(['apps/auth/src/proxyCredential.ts'])
    },
    'PERF-MANDATE-VERIFY': async () => {
      const res = await authenticate(signedMandate, { issuer: jwksUrl, audience, zoneId, revocations: revStore })
      if (!res.ok) throw new Error(`PERF-MANDATE-VERIFY failed: ${res.error.code}`)
      return res
    },
  }

  const results = []
  let allPassed = true

  try {
    for (const budget of config.budgets) {
      const fn = workloads[budget.id]
      if (!fn) {
        allPassed = false
        results.push({ id: budget.id, ok: false, error: 'Missing benchmark workload' })
        continue
      }
      const delay = !injectTarget || injectTarget === budget.id ? injectDelayMs : 0
      const metrics = await measure(budget.iterations, fn, delay)
      const latencyOk = metrics.p95Ms <= budget.maxP95Ms
      const heapOk = metrics.heapDeltaMb <= budget.maxHeapDeltaMb
      const ok = latencyOk && heapOk
      if (!ok) allPassed = false
      results.push({
        id: budget.id,
        goldenPath: budget.goldenPath,
        ok,
        maxP95Ms: budget.maxP95Ms,
        maxHeapDeltaMb: budget.maxHeapDeltaMb,
        ...metrics,
      })
    }
  } finally {
    await new Promise((resolveClose) => jwksServer.close(() => resolveClose()))
    rmSync(tmpDir, { recursive: true, force: true })
  }

  const report = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    ok: allPassed,
    results,
  }

  if (options.writeReport !== false && injectDelayMs === 0) {
    mkdirSync(dirname(REPORT_PATH), { recursive: true })
    writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
  }
  return report
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  const jsonMode = args.includes('--json')
  const delayIdx = args.indexOf('--inject-delay-ms')
  const targetIdx = args.indexOf('--inject-target')
  const injectDelayMs = delayIdx !== -1 ? Number(args[delayIdx + 1]) : 0
  const injectTarget = targetIdx !== -1 ? args[targetIdx + 1] : null
  const report = await runPerformanceBudgets({ injectDelayMs, injectTarget })
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    console.log(`[${report.ok ? 'PASS' : 'FAIL'}] Performance Budgets (${report.results.length} hot paths)`)
    for (const r of report.results) {
      console.log(
        `  - [${r.ok ? 'PASS' : 'FAIL'}] ${r.id}: p50=${r.p50Ms}ms p95=${r.p95Ms}ms (budget<=${r.maxP95Ms}ms) heapDelta=${r.heapDeltaMb}MB`,
      )
    }
  }
  process.exit(report.ok ? 0 : 1)
}
