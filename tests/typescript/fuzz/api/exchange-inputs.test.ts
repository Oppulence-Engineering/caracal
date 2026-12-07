// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// API fuzz-style property tests: random and adversarial inputs must not crash or leak.

import { describe, it, expect } from 'vitest'
import type { DB } from '../../../../apps/api/src/db.js'
import type { RedisClient } from '../../../../apps/api/src/redis.js'
import { buildApp } from '../../../../apps/api/src/app.js'
import { apiAppDeps } from '../../../shared/test-utils/typescript/api-app.js'

function deps() {
  const base = apiAppDeps()
  const origQuery = base.db.query.getMockImplementation()!
  const clientQuery = (sql: string, params?: unknown[]) => {
    if (typeof sql === 'string' && sql.includes('INSERT INTO zones')) {
      return Promise.resolve({
        rows: [
          {
            id: 'z-fuzz',
            name: String(params?.[1] ?? 'zone'),
            slug: String(params?.[2] ?? 'zone'),
            dcr_enabled: false,
            operator_coauthor_badge: true,
            operator_governed: true,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        rowCount: 1,
      })
    }
    if (typeof sql === 'string' && sql.includes('INSERT INTO admin_audit_events')) {
      return Promise.resolve({ rows: [{ id: 'aud-fuzz' }], rowCount: 1 })
    }
    return origQuery(sql, params)
  }
  base.db.query.mockImplementation(clientQuery)
  base.db.connect.mockResolvedValue({
    query: clientQuery,
    release: () => undefined,
  })
  return base
}

const adversarialSlugInputs = [
  '',
  ' ',
  '   ',
  '\t\n\r',
  'a'.repeat(1000),
  '<script>alert(1)</script>',
  "'; DROP TABLE zones; --",
  '../../etc/passwd',
  '\x00null\x00byte',
  '{"$gt":""}',
  'undefined',
  'null',
  'true',
  '[]',
  '{}',
]

const adversarialNameInputs = ['', ' ', 'a'.repeat(10_000), '\u0000zero', '\uFEFFbom', '<img src=x onerror=alert(1)>']

describe('Zone creation with adversarial names', () => {
  it.each(adversarialNameInputs)('rejects or safely handles without 5xx for name: %j', async (name) => {
    const { cfg, db, redis } = deps()
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/zones',
      headers: { authorization: 'Bearer admin-secret' },
      payload: { name },
    })
    expect(res.statusCode).toBeGreaterThanOrEqual(200)
    expect(res.statusCode).toBeLessThan(500)
    expect(res.body).not.toMatch(/at\s+\w+\s+\(/)
    await app.close()
  })
})

describe('Zone creation with adversarial slugs', () => {
  it.each(adversarialSlugInputs)('rejects or safely handles without 5xx for slug: %j', async (slug) => {
    const { cfg, db, redis } = deps()
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/zones',
      headers: { authorization: 'Bearer admin-secret' },
      payload: { name: 'Test Zone', slug },
    })
    expect(res.statusCode).toBeGreaterThanOrEqual(200)
    expect(res.statusCode).toBeLessThan(500)
    expect(res.body).not.toMatch(/at\s+\w+\s+\(/)
    await app.close()
  })
})

describe('GET requests with adversarial IDs', () => {
  const endpoints = ['/v1/zones/', '/v1/zones/z1/applications/', '/v1/zones/z1/resources/', '/v1/zones/z1/providers/']
  const ids = ["'; DROP TABLE zones;--", '../admin', '%00', 'a'.repeat(500), '<script>', '../../']

  for (const base of endpoints) {
    it.each(ids)(`GET ${base}%j rejects without 5xx`, async (id) => {
      const { cfg, db, redis } = deps()
      const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
      const res = await app.inject({
        method: 'GET',
        url: base + encodeURIComponent(id),
        headers: { authorization: 'Bearer admin-secret' },
      })
      expect(res.statusCode).toBeGreaterThanOrEqual(400)
      expect(res.statusCode).toBeLessThan(500)
      await app.close()
    })
  }
})

describe('POST with random content-type bodies', () => {
  it('returns 4xx for JSON with wrong content type', async () => {
    const { cfg, db, redis } = deps()
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/zones',
      headers: {
        authorization: 'Bearer admin-secret',
        'content-type': 'text/plain',
      },
      body: '{"name":"test"}',
    })
    expect([400, 415]).toContain(res.statusCode)
    await app.close()
  })

  it('handles deeply nested JSON without stack overflow or 5xx', async () => {
    const { cfg, db, redis } = deps()
    const app = await buildApp({ cfg, db: db as unknown as DB, redis: redis as unknown as RedisClient })
    let nested: Record<string, unknown> = { name: 'deep' }
    for (let i = 0; i < 100; i++) nested = { nested }

    const res = await app.inject({
      method: 'POST',
      url: '/v1/zones',
      headers: { authorization: 'Bearer admin-secret' },
      payload: nested,
    })
    expect(res.statusCode).toBeGreaterThanOrEqual(400)
    expect(res.statusCode).toBeLessThan(500)
    await app.close()
  })
})
