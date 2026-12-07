// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Frontend golden path UX verification covering list denial interception, identity reconciliation on account switch, system-zone view-only enforcement, and validation boundaries.

// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { consoleApi, ConsoleApiError } from '../../../../apps/web/src/platform/api/client.ts'
import {
  completeOnboarding,
  getActiveZoneId,
  isOnboarded,
  reconcileLocalIdentity,
  setActiveZoneId,
} from '../../../../apps/web/src/platform/state/localInstall.ts'
import { isSystemZone } from '../../../../apps/web/src/platform/state/zones.ts'
import { validateResourceIdentifier, validateZoneSlug } from '../../../../apps/web/src/platform/api/validation.ts'

describe('GP-AUTH-001 Web Console UX: denial interception, identity reconciliation, and validation', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('intercepts 403 access_denied in requestList (consoleApi.zones.list) and redirects to /access-denied (REG-014)', async () => {
    const assign = vi.fn()
    const originalLocation = window.location
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...originalLocation, pathname: '/zones', assign },
    })
    globalThis.fetch = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: 'access_denied' }), {
          status: 403,
          headers: { 'content-type': 'application/json' },
        }),
    ) as unknown as typeof fetch

    try {
      await expect(consoleApi.zones.list()).rejects.toBeInstanceOf(ConsoleApiError)
      expect(assign).toHaveBeenCalledWith('/access-denied')
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
    }
  })

  it('wipes cached onboarding and active zone state when server user ID changes on account switch', () => {
    reconcileLocalIdentity('user-richard')
    completeOnboarding({
      fullName: 'Richard Hendricks',
      displayName: 'richard',
      email: 'richard.hendricks@piedpiper.example',
      role: 'Founder',
    })
    setActiveZoneId('zone-pied-piper')
    expect(isOnboarded()).toBe(true)
    expect(getActiveZoneId()).toBe('zone-pied-piper')

    // Switching accounts must wipe prior account's local state so URLs/zones cannot bleed across accounts
    reconcileLocalIdentity('user-monica')
    expect(isOnboarded()).toBe(false)
    expect(getActiveZoneId()).toBeNull()
  })

  it('identifies reserved system zones consistently with backend predicates', () => {
    expect(isSystemZone({ name: 'caracal.sys/control', slug: 'control' })).toBe(true)
    expect(isSystemZone({ name: 'Control', slug: 'caracal-sys-control' })).toBe(true)
    expect(isSystemZone({ name: 'Pied Piper Production', slug: 'pied-piper-production' })).toBe(false)
  })

  it('validates zone and resource slugs cleanly for valid and adversarial inputs', () => {
    expect(validateZoneSlug('pied-piper-prod')).toBeUndefined()
    expect(validateZoneSlug('INVALID SLUG!')).toBeDefined()
    expect(validateZoneSlug('../escape')).toBeDefined()

    expect(validateResourceIdentifier('pipernet-api')).toBeUndefined()
    expect(validateResourceIdentifier('<script>alert(1)</script>')).toBeDefined()
  })
})
