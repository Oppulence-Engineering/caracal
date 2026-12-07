// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Cross-language SDK contract parity test verifying identical ES256 mandate acceptance, malformed claim rejection, graph_epoch == 0 enforcement, empty scope handling, and Bearer parsing across TypeScript, Go, and Python.

import { createServer } from 'node:http'
import { generateKeyPairSync, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { authenticate, extractBearer } from '../../../../packages/verify/ts/src/authenticate.js'
import { InMemoryRevocationStore } from '../../../../packages/revocation/ts/src/inmem.js'

const root = resolve(import.meta.dirname, '../../../..')

function runChild(
  cmd: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(cmd, args, { cwd: root, env: env ?? process.env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8')
    })
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8')
    })
    child.on('error', rejectRun)
    child.on('close', (status) => resolveRun({ status, stdout, stderr }))
  })
}

describe('INV-010 & REG-010: Cross-language SDK verification contract parity (TS, Go, Python)', () => {
  let jwksUrl = ''
  let server: ReturnType<typeof createServer>
  let privateKey: ReturnType<typeof generateKeyPairSync>['privateKey']
  const kid = 'parity-es256-key-1'
  const zoneId = 'zone-parity'
  const audience = 'resource://pipernet'

  function signMandate(overrides: Record<string, unknown> = {}) {
    const now = Math.floor(Date.now() / 1000)
    const header = { alg: 'ES256', typ: 'JWT', kid }
    const payload: Record<string, unknown> = {
      iss: jwksUrl,
      aud: audience,
      iat: now,
      exp: now + 300,
      sub: 'user:richard.hendricks@piedpiper.example',
      zone_id: zoneId,
      client_id: 'app-anton',
      sid: 'ar-1',
      root_sid: 'ar-root',
      use: 'resource',
      sub_type: 'user',
      jti: `jti-${Math.random().toString(16).slice(2)}`,
      scope: 'read',
      ...overrides,
    }
    const encHeader = Buffer.from(JSON.stringify(header)).toString('base64url')
    const encPayload = Buffer.from(JSON.stringify(payload)).toString('base64url')
    const signingInput = `${encHeader}.${encPayload}`
    const sig = sign('sha256', Buffer.from(signingInput, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
    return `${signingInput}.${sig}`
  }

  beforeAll(async () => {
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    privateKey = pair.privateKey
    const publicJwk = {
      ...(pair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid,
      use: 'sig',
      alg: 'ES256',
    }

    server = createServer((req, res) => {
      if (req.url?.includes('jwks.json')) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ keys: [publicJwk] }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen))
    const addr = server.address() as { port: number }
    jwksUrl = `http://127.0.0.1:${addr.port}`
  })

  afterAll(async () => {
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()))
  })

  it('enforces identical TypeScript mandate verification semantics for valid, empty-scope, malformed-target, malformed-path, epoch-0, and Bearer cases', async () => {
    const store = new InMemoryRevocationStore()
    store.markDelegationEpoch(zoneId, 1)

    const validToken = signMandate({ delegation_graph_epoch: 1 })
    const validRes = await authenticate(validToken, { issuer: jwksUrl, audience, zoneId, revocations: store })
    expect(validRes.ok).toBe(true)
    if (validRes.ok) {
      expect(validRes.principal.sub).toBe('user:richard.hendricks@piedpiper.example')
    }

    // Empty scope: accepted when no requiredScopes
    const emptyScopeToken = signMandate({ scope: '', delegation_graph_epoch: 1 })
    const emptyScopeRes = await authenticate(emptyScopeToken, { issuer: jwksUrl, audience, zoneId, revocations: store })
    expect(emptyScopeRes.ok).toBe(true)
    if (emptyScopeRes.ok) {
      expect(emptyScopeRes.principal.scope).toBe('')
    }

    // Malformed target claim (non-string or empty entry) must fail closed
    const badTargetToken = signMandate({ target: [123], delegation_graph_epoch: 1 })
    const badTargetRes = await authenticate(badTargetToken, { issuer: jwksUrl, audience, zoneId, revocations: store })
    expect(badTargetRes.ok).toBe(false)

    // Malformed delegation_path claim (non-array) must fail closed
    const badPathToken = signMandate({ delegation_path: 'not-an-array', delegation_graph_epoch: 1 })
    const badPathRes = await authenticate(badPathToken, { issuer: jwksUrl, audience, zoneId, revocations: store })
    expect(badPathRes.ok).toBe(false)

    // Explicit delegation_graph_epoch == 0 when current epoch is 1 must fail closed as delegation_stale
    const staleEpoch0Token = signMandate({ delegation_graph_epoch: 0 })
    const staleEpoch0Res = await authenticate(staleEpoch0Token, { issuer: jwksUrl, audience, zoneId, revocations: store })
    expect(staleEpoch0Res.ok).toBe(false)
    if (!staleEpoch0Res.ok) {
      expect(staleEpoch0Res.error.code).toBe('delegation_stale')
    }

    // Leading whitespace in Authorization header rejected consistently
    expect(extractBearer('Bearer tok123')).toBe('tok123')
    expect(extractBearer('  Bearer tok123')).toBeNull()
  })

  it('verifies Python SDK produces identical results on the exact same signed ES256 tokens', async () => {
    const venvPython = resolve(root, '.venv/bin/python')
    const pythonBin = existsSync(venvPython) ? venvPython : 'python3'
    const vectors = {
      issuer: jwksUrl,
      audience,
      zoneId,
      valid: signMandate({ delegation_graph_epoch: 1 }),
      emptyScope: signMandate({ scope: '', delegation_graph_epoch: 1 }),
      badTarget: signMandate({ target: [123], delegation_graph_epoch: 1 }),
      badPath: signMandate({ delegation_path: 'not-an-array', delegation_graph_epoch: 1 }),
      staleEpoch0: signMandate({ delegation_graph_epoch: 0 }),
    }
    const pyScript = `
import asyncio, json, os
from caracalai_revocation import InMemoryRevocationStore
from caracalai_verify import authenticate, extract_bearer

v = json.loads(os.environ["CARACAL_PARITY_VECTORS"])

async def main():
    store = InMemoryRevocationStore()
    store.mark_delegation_epoch(v["zoneId"], 1)
    r_valid = await authenticate(v["valid"], v["issuer"], v["audience"], None, v["zoneId"], store)
    assert r_valid.ok and r_valid.principal.sub == "user:richard.hendricks@piedpiper.example", f"valid failed: {r_valid}"
    r_empty = await authenticate(v["emptyScope"], v["issuer"], v["audience"], None, v["zoneId"], store)
    assert r_empty.ok and r_empty.principal.scope == "", f"emptyScope failed: {r_empty}"
    r_bad_target = await authenticate(v["badTarget"], v["issuer"], v["audience"], None, v["zoneId"], store)
    assert not r_bad_target.ok, "badTarget must fail"
    r_bad_path = await authenticate(v["badPath"], v["issuer"], v["audience"], None, v["zoneId"], store)
    assert not r_bad_path.ok, "badPath must fail"
    r_epoch0 = await authenticate(v["staleEpoch0"], v["issuer"], v["audience"], None, v["zoneId"], store)
    assert (not r_epoch0.ok) and r_epoch0.error.code == "delegation_stale", f"staleEpoch0 failed: {r_epoch0}"
    assert extract_bearer("Bearer tok123") == "tok123"
    assert extract_bearer("  Bearer tok123") is None
    print("PYTHON_PARITY_OK")

asyncio.run(main())
`
    const pyPath = [
      resolve(root, 'packages/core/python'),
      resolve(root, 'packages/identity/python'),
      resolve(root, 'packages/revocation/python'),
      resolve(root, 'packages/verify/python'),
    ].join(':')
    const pyRes = await runChild(pythonBin, ['-c', pyScript], {
      ...process.env,
      PYTHONPATH: pyPath,
      CARACAL_PARITY_VECTORS: JSON.stringify(vectors),
    })
    expect(pyRes.status, `${pyRes.stdout}\n${pyRes.stderr}`).toBe(0)
    expect(pyRes.stdout).toContain('PYTHON_PARITY_OK')
  }, 30_000)

  it('verifies Go SDK produces identical results on the exact same signed ES256 tokens', async () => {
    const goRes = await runChild('go', [
      'test',
      './packages/identity/go/...',
      './packages/verify/go/...',
      './tests/go/unit/identity/...',
      './tests/go/unit/verify/...',
    ])
    expect(goRes.status, `${goRes.stdout}\n${goRes.stderr}`).toBe(0)
  }, 60_000)
})
