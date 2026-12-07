// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Resolves and enforces Console access from the allowlist file managed by `caracal allowlist`.

import { readFileSync } from 'node:fs'

import type { AuthConfig } from './config.ts'
import { logger } from './logger.ts'

type AllowlistConfig = Pick<AuthConfig, 'operatorAllowlistFile' | 'operatorAllowlistEnv' | 'openRegistration'>

export type AccessDecision = 'allowed' | 'locked' | 'removed' | 'denied'

type EntryStatus = 'active' | 'locked' | 'removed'

type Entries = Record<string, EntryStatus>

// The minimal Better Auth context surface enforcement needs, typed structurally so hooks and
// HTTP handlers can pass the live auth context without an import cycle.
export interface EnforcementContext {
  internalAdapter: {
    deleteUser(userId: string): Promise<unknown>
    deleteUserSessions(userId: string): Promise<unknown>
  }
  adapter: {
    deleteMany(input: { model: string; where: { field: string; value: string }[] }): Promise<unknown>
  }
}

interface ReadEntriesResult {
  entries: Entries
  corrupt: boolean
}

// Reads the allowlist fresh on every call so `caracal allowlist` changes on the host take
// effect on the next request without a restart. An absent file falls back to deployment posture;
// any unreadable or malformed file fails closed regardless of registration posture.
function readEntries(path: string): ReadEntriesResult {
  if (!path) return { entries: {}, corrupt: false }
  let raw: string
  try {
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { entries: {}, corrupt: false }
    }
    logger.error('operator allowlist is present but unreadable; denying all access until fixed', {
      path,
      code: (err as NodeJS.ErrnoException).code,
    })
    return { entries: {}, corrupt: true }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    logger.error('operator allowlist is malformed; denying all access until fixed', { path })
    return { entries: {}, corrupt: true }
  }
  const emails = (parsed as { emails?: unknown } | null)?.emails
  if (typeof emails !== 'object' || emails === null || Array.isArray(emails)) {
    logger.error('operator allowlist is malformed; denying all access until fixed', { path })
    return { entries: {}, corrupt: true }
  }
  const entries: Entries = {}
  for (const [email, status] of Object.entries(emails)) {
    const key = email.trim().toLowerCase()
    if (key && (status === 'active' || status === 'locked' || status === 'removed')) entries[key] = status
  }
  return { entries, corrupt: false }
}

// Declarative admission for platforms without a writable host: a comma-separated
// list of active entries supplied at deployment time. Entries hold admission
// policy, not credentials, so environment delivery is appropriate. File entries
// win per address, so lifecycle decisions made with `caracal allowlist` (locks,
// removal tombstones) override the deployment default.
function envEntries(raw: string): Entries {
  const entries: Entries = {}
  for (const piece of raw.split(',')) {
    const entry = piece.trim().toLowerCase()
    if (entry) entries[entry] = 'active'
  }
  return entries
}

// Decides whether an email may register, sign in, and use the Console. A matching entry is
// always authoritative: exact entries win over `@domain` suffixes, `locked` suspends access
// with the account kept intact, and `removed` is an explicit erasure tombstone written by
// `caracal allowlist remove` - never inferred from absence, so a missing or corrupted file can
// only ever deny, not destroy. Active or locked entries put the list in enforcing mode for
// everyone else; with no such entries, access follows the open-registration default (open in
// development, fail-closed in production).
export function resolveAccess(email: string, cfg: AllowlistConfig): AccessDecision {
  const normalized = email.trim().toLowerCase()
  if (!normalized) return 'denied'
  const fileResult = readEntries(cfg.operatorAllowlistFile)
  if (fileResult.corrupt) return 'denied'
  const entries = { ...envEntries(cfg.operatorAllowlistEnv), ...fileResult.entries }
  const atIndex = normalized.indexOf('@')
  const domainKey = atIndex > 0 ? normalized.slice(atIndex) : ''
  const match = entries[normalized] ?? (domainKey ? entries[domainKey] : undefined)
  if (match === 'active') return 'allowed'
  if (match === 'locked') return 'locked'
  if (match === 'removed') return 'removed'
  const enforcing = Object.values(entries).some((status) => status !== 'removed')
  return enforcing ? 'denied' : cfg.openRegistration ? 'allowed' : 'denied'
}

// Applies the server-side consequence of a denial. `removed` erases the account's auth records
// (user, sessions, linked provider accounts, pending verifications) exactly like self-service
// account deletion; every other denial revokes the account's sessions so a live browser is
// signed out rather than left riding a session it can no longer use. Idempotent: repeated
// enforcement of an already-erased or already-revoked account is a no-op.
export async function enforceDenial(
  ctx: EnforcementContext,
  access: Exclude<AccessDecision, 'allowed'>,
  user: { id: string; email: string },
): Promise<void> {
  if (access === 'removed') {
    await ctx.internalAdapter.deleteUser(user.id)
    await ctx.adapter.deleteMany({
      model: 'verification',
      where: [{ field: 'identifier', value: user.email }],
    })
    return
  }
  await ctx.internalAdapter.deleteUserSessions(user.id)
}
