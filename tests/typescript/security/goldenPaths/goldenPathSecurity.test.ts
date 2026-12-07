// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Security, adversarial, and regression tests locking golden path authorization, tenant isolation, path confinement, allowlist, Rego, and secret-access invariants.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Fastify from 'fastify'

vi.hoisted(() => {
  process.env.ISSUER_URL ??= 'http://127.0.0.1:8080'
  process.env.DATABASE_URL ??= 'postgres://localhost/caracal'
  process.env.REDIS_URL ??= 'redis://127.0.0.1:6379'
  process.env.STS_URL ??= 'http://127.0.0.1:8080'
  process.env.AGENT_COORDINATOR_SCOPE ??= 'agent:lifecycle'
  process.env.CARACAL_MODE ??= 'dev'
})

import {
  ACCOUNT_ASSERTION_HEADER,
  isApprovalDecisionPath,
  isSecretReadPath,
  isSystemZoneRecord,
  isValidRouteId,
  signAccountAssertion,
  verifyAccountAssertion,
} from '../../../../packages/serverCore/ts/src/index.js'
import { shouldRetryWithFallback } from '../../../../apps/auth/src/proxyCredential.ts'
import { resolveAccess } from '../../../../apps/auth/src/allowlist.ts'
import { safeTarget } from '../../../../apps/auth/src/security.ts'
import { redactDiagnostics } from '../../../../apps/auth/src/diagnostics.ts'
import { validateAuthzPolicy } from '../../../../apps/api/src/rego.js'
import { buildApp } from '../../../../apps/api/src/app.js'
import type { DB } from '../../../../apps/api/src/db.js'
import type { RedisClient } from '../../../../apps/api/src/redis.js'
import { apiAppDeps } from '../../../shared/test-utils/typescript/api-app.js'
import { delegationsRoutes } from '../../../../apps/coordinator/src/routes/delegations.js'

describe('INV-001 & REG-001: No bootstrap escalation on account-bound 401 and strict account assertion enforcement', () => {
  it('refuses fallback retry on 401 whenever the request is account-bound', () => {
    expect(shouldRetryWithFallback(401, 'cat_read', 'cat_admin_god', true)).toBe(false)
    expect(shouldRetryWithFallback(401, 'cat_write', 'cat_admin_god', true)).toBe(false)
    expect(shouldRetryWithFallback(401, 'cat_approve', 'cat_admin_god', true)).toBe(false)
    expect(shouldRetryWithFallback(401, 'cat_read', 'cat_admin_god', false)).toBe(true)
  })

  it('rejects invalid x-caracal-account even when presented with bootstrap admin token', async () => {
    const { cfg, db, redis } = apiAppDeps({ adminToken: 'admin-secret', adminCreatedBy: 'env-bootstrap' })
    cfg.bootstrapAdminToken = 'admin-secret'
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    const res = await app.inject({
      method: 'GET',
      url: '/v1/zones/z1',
      headers: {
        authorization: 'Bearer admin-secret',
        [ACCOUNT_ASSERTION_HEADER]: 'v1.forged.9999999999.badmac',
      },
    })
    expect(res.statusCode).toBe(401)
    expect(res.json()).toEqual({ error: 'invalid_account_assertion' })
    await app.close()
  })

  it('blocks cross-account zone access even when bootstrap token carries a valid account assertion', async () => {
    const { cfg, db, redis } = apiAppDeps({ adminToken: 'admin-secret', adminCreatedBy: 'env-bootstrap' })
    cfg.bootstrapAdminToken = 'admin-secret'
    const origQuery = db.query.getMockImplementation()!
    db.query.mockImplementation((sql: string, params?: unknown[]) => {
      if (typeof sql === 'string' && sql.includes('FROM zones WHERE id = $1')) {
        return Promise.resolve({
          rows: [{ name: 'Pied Piper Production', slug: 'pied-piper-prod', owner_account_id: 'acct-other' }],
          rowCount: 1,
        })
      }
      return origQuery(sql, params)
    })
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    const assertion = signAccountAssertion('admin-secret', 'acct-attacker', Math.floor(Date.now() / 1000) + 60)
    const res = await app.inject({
      method: 'GET',
      url: '/v1/zones/z-victim',
      headers: {
        authorization: 'Bearer admin-secret',
        [ACCOUNT_ASSERTION_HEADER]: assertion,
      },
    })
    expect(res.statusCode).toBe(403)
    expect(res.json()).toEqual({ error: 'zone_forbidden' })
    await app.close()
  })

  it('rejects expired and tampered account assertions', () => {
    const now = 1_800_000_000
    const token = signAccountAssertion('secret-key', 'acct-1', now + 60)
    expect(verifyAccountAssertion('secret-key', token, now)).toEqual({ accountId: 'acct-1' })
    expect(verifyAccountAssertion('secret-key', token, now + 60)).toBeNull()
    expect(verifyAccountAssertion('secret-key', `${token}x`, now)).toBeNull()
    expect(verifyAccountAssertion('wrong-key', token, now)).toBeNull()
  })
})

describe('INV-002 & REG-002: Diagnostics topology redaction', () => {
  it('strips internal apiUrl and service probe URLs before crossing browser trust boundary', () => {
    const rawReport = {
      ok: true,
      context: { apiUrl: 'http://internal-api:3000', mode: 'dev' },
      checks: [{ id: 'api', status: 'pass', summary: 'Reachable', detail: 'http://internal-api:3000/ready' }],
    } as unknown as Parameters<typeof redactDiagnostics>[0]
    const redacted = JSON.stringify(redactDiagnostics(rawReport))
    expect(redacted).not.toContain('http://internal-api:3000')
  })
})

describe('INV-003 & REG-003: Proxy path confinement and route ID validation', () => {
  it('rejects path traversal and encoded separators in safeTarget and isValidRouteId', () => {
    expect(safeTarget('http://api:3000', '/v1/zones/../metrics', '/v1/')).toBeUndefined()
    expect(safeTarget('http://api:3000', '/v1/zones/%2e%2e/admin-tokens', '/v1/')).toBeUndefined()
    expect(safeTarget('http://api:3000', '/v1/zones/z1%2fapplications', '/v1/')).toBeUndefined()
    expect(safeTarget('http://api:3000', '/v1/zones/z1%5capplications', '/v1/')).toBeUndefined()
    expect(safeTarget('http://api:3000', '/v1/zones/z1/applications/app1', '/v1/')).toBe('http://api:3000/v1/zones/z1/applications/app1')

    expect(isValidRouteId('z1')).toBe(true)
    expect(isValidRouteId('..')).toBe(false)
    expect(isValidRouteId('z1/../../metrics')).toBe(false)
    expect(isValidRouteId('')).toBe(false)
    expect(isValidRouteId('a'.repeat(129))).toBe(false)
  })
})

describe('INV-004 & REG-004: Allowlist fails closed on corruption even under openRegistration', () => {
  let dir: string
  let allowlistPath: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'caracal-sec-allowlist-'))
    allowlistPath = join(dir, 'allowlist.json')
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('denies access when allowlist JSON is corrupt even if openRegistration is true', () => {
    writeFileSync(allowlistPath, '{corrupted json')
    expect(
      resolveAccess('richard.hendricks@piedpiper.example', {
        operatorAllowlistFile: allowlistPath,
        operatorAllowlistEnv: '',
        openRegistration: true,
      }),
    ).toBe('denied')
  })

  it('denies access when allowlist path is unreadable (EISDIR) even if openRegistration is true', () => {
    expect(
      resolveAccess('richard.hendricks@piedpiper.example', {
        operatorAllowlistFile: dir,
        operatorAllowlistEnv: '',
        openRegistration: true,
      }),
    ).toBe('denied')
  })

  it('matches uppercase keys stored in JSON file and does not mis-match emails without @', () => {
    writeFileSync(allowlistPath, JSON.stringify({ emails: { 'Richard.Hendricks@PiedPiper.Example': 'active', e: 'active' } }))
    expect(
      resolveAccess('richard.hendricks@piedpiper.example', {
        operatorAllowlistFile: allowlistPath,
        operatorAllowlistEnv: '',
        openRegistration: false,
      }),
    ).toBe('allowed')
    expect(
      resolveAccess('nope', {
        operatorAllowlistFile: allowlistPath,
        operatorAllowlistEnv: '',
        openRegistration: false,
      }),
    ).toBe('denied')
  })
})

describe('INV-005 & REG-005: Delegation lapsed parent fail-closed and resource widening prevention', () => {
  it('returns 403 parent_delegation_not_active when parent_edge_id is supplied but no active parent edges exist', async () => {
    const app = Fastify()
    const client = {
      query: vi.fn(async (sql: string) => {
        if (sql.includes('FROM sessions') && sql.includes('FOR SHARE')) {
          return {
            rows: [
              { id: 'sess-src', application_id: 'app-1', status: 'active' },
              { id: 'sess-dst', application_id: 'app-2', status: 'active' },
            ],
          }
        }
        if (sql.includes('FROM resources')) {
          return { rows: [{ id: 'res-1', identifier: 'resource://pipernet', scopes: ['read'] }] }
        }
        if (sql.includes('FROM delegation_edges') && sql.includes('target_session_id = $2')) {
          return { rows: [] }
        }
        return { rows: [] }
      }),
      release: vi.fn(),
    }
    app.decorate('db', { connect: vi.fn(async () => client), query: client.query } as never)
    app.decorate('redis', { incr: vi.fn(async () => 1), expire: vi.fn(async () => 1) } as never)
    app.addHook('preHandler', async (req) => {
      ;(req as unknown as { caracalAuth: unknown }).caracalAuth = {
        subject: 'app-1',
        clientId: 'app-1',
        zoneId: 'z1',
        scopes: ['agent:lifecycle', 'coordinator.admin'],
        sessionId: 'sid-1',
      }
    })
    await app.register(delegationsRoutes)
    const res = await app.inject({
      method: 'POST',
      url: '/zones/z1/delegations',
      payload: {
        source_session_id: 'sess-src',
        target_session_id: 'sess-dst',
        issuer_application_id: 'app-1',
        receiver_application_id: 'app-2',
        parent_edge_id: 'edge-expired-1',
        resource_id: 'res-1',
        scopes: ['read'],
        ttl_seconds: 60,
      },
    })
    expect(res.statusCode).toBe(403)
    expect(res.json()).toEqual({ error: 'parent_delegation_not_active' })
    await app.close()
  })

  it('rejects child delegation that passes parent.resource_id plus extra constraints.resources', async () => {
    const app = Fastify()
    const client = {
      query: vi.fn(async (sql: string) => {
        if (sql.includes('FROM sessions') && sql.includes('FOR SHARE')) {
          return {
            rows: [
              { id: 'sess-src', application_id: 'app-1', status: 'active' },
              { id: 'sess-dst', application_id: 'app-2', status: 'active' },
            ],
          }
        }
        if (sql.includes('FROM resources')) {
          return {
            rows: [
              { id: 'res-1', identifier: 'resource://pipernet', scopes: ['read'] },
              { id: 'res-2', identifier: 'resource://hoolibox', scopes: ['read'] },
            ],
          }
        }
        if (sql.includes('FROM delegation_edges') && sql.includes('target_session_id = $2')) {
          return {
            rows: [
              {
                id: 'edge-parent',
                resource_id: 'res-1',
                resource_identifier: 'resource://pipernet',
                scopes: ['read'],
                constraints_json: { max_hops: 3 },
                expires_at: new Date(Date.now() + 300_000).toISOString(),
              },
            ],
          }
        }
        return { rows: [] }
      }),
      release: vi.fn(),
    }
    app.decorate('db', { connect: vi.fn(async () => client), query: client.query } as never)
    app.decorate('redis', { incr: vi.fn(async () => 1), expire: vi.fn(async () => 1) } as never)
    app.addHook('preHandler', async (req) => {
      ;(req as unknown as { caracalAuth: unknown }).caracalAuth = {
        subject: 'app-1',
        clientId: 'app-1',
        zoneId: 'z1',
        scopes: ['agent:lifecycle', 'coordinator.admin'],
        sessionId: 'sid-1',
      }
    })
    await app.register(delegationsRoutes)
    const res = await app.inject({
      method: 'POST',
      url: '/zones/z1/delegations',
      payload: {
        source_session_id: 'sess-src',
        target_session_id: 'sess-dst',
        issuer_application_id: 'app-1',
        receiver_application_id: 'app-2',
        parent_edge_id: 'edge-parent',
        resource_id: 'res-1',
        scopes: ['read'],
        constraints: { resources: ['resource://pipernet', 'resource://hoolibox'] },
        ttl_seconds: 60,
      },
    })
    expect(res.statusCode).toBe(403)
    expect(res.json()).toEqual({ error: 'delegation_exceeds_parent_authority' })
    await app.close()
  })
})

describe('INV-012 & REG-008: Rego static validator rejects indexed, multiline, tight-if, and semicolon-separated result rules', () => {
  it('rejects result["decision"] := "allow", result.decision, multiline brackets, tight if{, and semicolon rules', () => {
    const cases = [
      `# caracal:data-document\npackage caracal.authz\ngrants := {"resource://pipernet": ["read"]}\nresult["decision"] := "allow"\n`,
      `# caracal:data-document\npackage caracal.authz\ngrants := {"resource://pipernet": ["read"]}\nresult.decision := "allow"\n`,
      `# caracal:data-document\npackage caracal.authz\ngrants := {"resource://pipernet": ["read"]}\nresult[\n"decision"\n] := "allow"\n`,
      `# caracal:data-document\npackage caracal.authz\ngrants := {"resource://pipernet": ["read"]}\nresult if{true}\n`,
      `# caracal:data-document\npackage caracal.authz\ngrants := {}; result := "allow"\n`,
    ]
    for (const policy of cases) {
      expect(validateAuthzPolicy(policy)).toBe('data_document_must_not_define_result')
    }
  })

  it('accepts valid data-document policies and rejects forbidden builtins', () => {
    const valid = `# caracal:data-document
package caracal.authz
grants := {"resource://pipernet": ["read"]}
`
    const builtin = `# caracal:data-document
package caracal.authz
grants := http.send({"method": "GET", "url": "https://evil.example"})
`
    expect(validateAuthzPolicy(valid)).toBeNull()
    expect(validateAuthzPolicy(builtin)).toBe('forbidden_builtin:http.send')
  })
})

describe('INV-013 & REG-007: Read-only and approve-only admin tokens cannot extract plaintext secrets', () => {
  it('classifies client-secret and workload secret endpoints as non-read-only secret reads', () => {
    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/app1/client-secret')).toBe(true)
    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/app1/client-secret/')).toBe(true)
    expect(isSecretReadPath('GET', '/v1/zones/z1/workloads/wl1/secret?format=json')).toBe(true)
    expect(isSecretReadPath('GET', '/v1/zones/z1/applications/app1')).toBe(false)
    expect(isApprovalDecisionPath('POST', '/v1/zones/z1/approvals/a1/approve')).toBe(true)
    expect(isApprovalDecisionPath('POST', '/v1/zones/z1/approvals/a1/approve/')).toBe(true)
    expect(isApprovalDecisionPath('GET', '/v1/zones/z1/approvals/a1/approve')).toBe(false)
    expect(isSystemZoneRecord({ name: 'caracal.sys/control', slug: 'custom' })).toBe(true)
    expect(isSystemZoneRecord({ name: 'Pied Piper', slug: 'caracal-sys-control' })).toBe(true)
    expect(isSystemZoneRecord({ name: 'Pied Piper', slug: 'pied-piper' })).toBe(false)
  })

  it('denies read-only admin token from reading application client-secret and workload secret', async () => {
    const { cfg, db, redis } = apiAppDeps({ adminToken: 'admin-secret', adminCapability: 'read' })
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })

    const appSecretRes = await app.inject({
      method: 'GET',
      url: '/v1/zones/z1/applications/app1/client-secret',
      headers: { authorization: 'Bearer admin-secret' },
    })
    expect(appSecretRes.statusCode).toBe(403)
    expect(appSecretRes.json()).toEqual({ error: 'admin_token_read_only' })

    const wlSecretRes = await app.inject({
      method: 'GET',
      url: '/v1/zones/z1/workloads/wl1/secret',
      headers: { authorization: 'Bearer admin-secret' },
    })
    expect(wlSecretRes.statusCode).toBe(403)
    expect(wlSecretRes.json()).toEqual({ error: 'admin_token_read_only' })

    await app.close()
  })
})
