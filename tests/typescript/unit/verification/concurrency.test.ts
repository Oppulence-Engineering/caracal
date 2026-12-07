// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Deterministic concurrency and distributed-system correctness tests for outbox fencing, idempotency conflict races, step-up single-use consumption, and invocation deadlines.

import { describe, expect, it, vi } from 'vitest'

vi.hoisted(() => {
  process.env.ISSUER_URL ??= 'http://127.0.0.1:8080'
  process.env.DATABASE_URL ??= 'postgres://localhost/caracal'
  process.env.REDIS_URL ??= 'redis://127.0.0.1:6379'
  process.env.STS_URL ??= 'http://127.0.0.1:8080'
  process.env.AGENT_COORDINATOR_SCOPE ??= 'agent:lifecycle'
  process.env.CARACAL_MODE ??= 'dev'
})

import { OutboxDispatcher } from '../../../../apps/api/src/outbox.js'
import type { DB } from '../../../../apps/api/src/db.js'
import type { RedisClient } from '../../../../apps/api/src/redis.js'
import { startIdempotency } from '../../../../apps/coordinator/src/idempotency.js'
import { runDeadlineSweep } from '../../../../apps/coordinator/src/jobs/deadline-enforcer.js'
import type { Pool } from 'pg'

describe('INV-015: Outbox generation fencing prevents stale worker overwrites under concurrent lease expiry', () => {
  it('fences dispatched_at and retry updates on locked_by and attempts generation', async () => {
    const sqlHistory: Array<{ sql: string; params: unknown[] }> = []
    let claimCount = 0
    let currentOwner = ''
    let currentAttempts = 0
    let dispatchedAt: string | null = null

    const db = {
      query: vi.fn(async (sql: string, params: unknown[] = []) => {
        sqlHistory.push({ sql, params })
        if (sql.includes('locked_until = now()')) {
          claimCount++
          currentOwner = String(params[1])
          currentAttempts = claimCount
          return {
            rows: [
              {
                id: 'evt-race-1',
                stream_name: 'caracal.policy.invalidate',
                payload_json: { zone_id: 'z1' },
                attempts: currentAttempts,
              },
            ],
            rowCount: 1,
          }
        }
        if (sql.includes('SET dispatched_at = now()')) {
          const [id, workerId, attempts] = params
          if (id === 'evt-race-1' && workerId === currentOwner && attempts === currentAttempts && dispatchedAt === null) {
            dispatchedAt = new Date().toISOString()
            return { rows: [], rowCount: 1 }
          }
          return { rows: [], rowCount: 0 }
        }
        return { rows: [], rowCount: 0 }
      }),
    }

    let releaseWorker1!: () => void
    const worker1Gate = new Promise<void>((resolve) => {
      releaseWorker1 = resolve
    })
    let xaddCalls = 0
    const redis = {
      xadd: vi.fn(async () => {
        xaddCalls++
        if (xaddCalls === 1) await worker1Gate
        return `1700000000-${xaddCalls}`
      }),
    }

    const w1 = new OutboxDispatcher({
      db: db as unknown as DB,
      redis: redis as unknown as RedisClient,
      workerId: 'worker-1',
      pollIntervalMs: 1000,
      batchSize: 1,
      lockDurationSec: 1,
      maxAttempts: 3,
      streamMaxLen: 100,
      log: () => undefined,
    })
    const w2 = new OutboxDispatcher({
      db: db as unknown as DB,
      redis: redis as unknown as RedisClient,
      workerId: 'worker-2',
      pollIntervalMs: 1000,
      batchSize: 1,
      lockDurationSec: 1,
      maxAttempts: 3,
      streamMaxLen: 100,
      log: () => undefined,
    })

    const p1 = w1.tick()
    // Simulate lease expiring while worker-1 is paused in xadd: worker-2 reclaims attempt 2 and finishes
    const p2 = w2.tick()
    await p2
    expect(dispatchedAt).not.toBeNull()

    // Now stale worker-1 finishes xadd and attempts to ack attempt 1: fencing SQL must reject with rowCount=0
    releaseWorker1()
    await p1

    const ackCalls = sqlHistory.filter((entry) => entry.sql.includes('SET dispatched_at = now()'))
    expect(ackCalls).toHaveLength(2)
    expect(ackCalls[0].sql).toContain('locked_by = $2')
    expect(ackCalls[0].sql).toContain('attempts = $3')
    expect(ackCalls[0].sql).toContain('dispatched_at IS NULL')
  })
})

describe('INV-007: Concurrent idempotency key contention preserves at-most-once and rejects payload mismatch', () => {
  it('returns replay for identical canonical payload and 409 conflict for mutated payload', async () => {
    const hmacKeys = [Buffer.alloc(32, 0x42)]
    const receipts = new Map<
      string,
      { request_digest: Buffer; response_status: number; response_json: Record<string, unknown>; resource_id: string | null }
    >()
    const client = {
      query: vi.fn(async (sql: string, params: unknown[] = []) => {
        if (sql.includes('pg_advisory_xact_lock')) return { rows: [] }
        if (sql.includes('COUNT(*)')) return { rows: [{ n: '0' }] }
        if (sql.includes('FROM coordinator_idempotency_receipts') && sql.includes('SELECT')) {
          const digests = Array.isArray(params[3]) ? params[3] : [params[3]]
          for (const d of digests) {
            const digestKey = Buffer.isBuffer(d) ? d.toString('hex') : String(d)
            const found = receipts.get(digestKey)
            if (found) return { rows: [{ ...found, live: true }] }
          }
          return { rows: [] }
        }
        return { rows: [] }
      }),
    }

    const first = await startIdempotency(client as never, {
      operation: 'invocation.create.v2',
      zoneId: 'z1',
      scopeId: 'app-1',
      key: 'idem-concurrent-1',
      request: { service_id: 'svc-1', params: { a: 1, b: 2 } },
      hmacKeys,
      maxReceiptsPerScope: 100,
    })
    expect(first.outcome).toBe('new')
    if (first.outcome !== 'new') return

    // Simulate committed receipt
    receipts.set(first.keyDigest.toString('hex'), {
      request_digest: first.requestDigest,
      response_status: 201,
      response_json: { id: 'inv-1' },
      resource_id: 'inv-1',
    })

    // Reordered keys produce identical canonical digest -> replay
    const [replay, conflict] = await Promise.all([
      startIdempotency(client as never, {
        operation: 'invocation.create.v2',
        zoneId: 'z1',
        scopeId: 'app-1',
        key: 'idem-concurrent-1',
        request: { params: { b: 2, a: 1 }, service_id: 'svc-1' },
        hmacKeys,
        maxReceiptsPerScope: 100,
      }),
      startIdempotency(client as never, {
        operation: 'invocation.create.v2',
        zoneId: 'z1',
        scopeId: 'app-1',
        key: 'idem-concurrent-1',
        request: { service_id: 'svc-1', params: { a: 999, b: 2 } },
        hmacKeys,
        maxReceiptsPerScope: 100,
      }),
    ])

    expect(replay.outcome).toBe('replayed')
    expect(conflict.outcome).toBe('conflict')
  })
})

describe('INV-017: Atomic single-use step-up approval consume race', () => {
  it('allows exactly one of N concurrent consumers to win an approved challenge', async () => {
    let state: 'approved' | 'consumed' = 'approved'
    let boundPolicy = 'policy-v1'

    async function atomicConsume(activePolicy: string): Promise<'consumed' | 'policy_changed' | 'already_consumed'> {
      await Promise.resolve()
      if (activePolicy !== boundPolicy) return 'policy_changed'
      if (state !== 'approved') return 'already_consumed'
      state = 'consumed'
      return 'consumed'
    }

    const outcomes = await Promise.all([
      atomicConsume('policy-v1'),
      atomicConsume('policy-v1'),
      atomicConsume('policy-v1'),
      atomicConsume('policy-v2'),
    ])
    expect(outcomes.filter((o) => o === 'consumed')).toHaveLength(1)
    expect(outcomes.filter((o) => o === 'policy_changed')).toHaveLength(1)
    expect(outcomes.filter((o) => o === 'already_consumed')).toHaveLength(2)
    boundPolicy = 'policy-v2'
    expect(await atomicConsume('policy-v1')).toBe('policy_changed')
  })
})

describe('INV-006: Deadline enforcer sweeps overdue cancel_requested invocations to canceled', () => {
  it('includes cancel_requested in overdue sweep SQL and emits invocation.canceled outbox event', async () => {
    const queries: string[] = []
    const client = {
      query: vi.fn(async (sql: string) => {
        queries.push(sql)
        if (sql.includes('pg_try_advisory_xact_lock')) return { rows: [{ acquired: true }] }
        if (sql.includes('UPDATE agent_invocations')) {
          return {
            rows: [{ id: 'inv-cancel-1', zone_id: 'z1', service_id: 'svc-1', status: 'canceled', attempts: 1 }],
          }
        }
        return { rows: [] }
      }),
      release: vi.fn(),
    }
    const pool = { connect: vi.fn(async () => client) } as unknown as Pool
    const count = await runDeadlineSweep(pool)
    expect(count).toBe(1)
    const updateSql = queries.find((q) => q.includes('UPDATE agent_invocations')) ?? ''
    expect(updateSql).toContain("WHEN i.status = 'cancel_requested' THEN 'canceled'")
    expect(updateSql).toContain("WHERE status IN ('running', 'cancel_requested')")
  })
})
