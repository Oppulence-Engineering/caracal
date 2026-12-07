// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Canonical zone namespace, route identifier, approval decision, and secret read path predicates shared across server apps.

export const SYSTEM_ZONE_NAME_PREFIX = 'caracal.sys/'
export const SYSTEM_ZONE_SLUG_PREFIX = 'caracal-sys-'

export const ROUTE_ID_PATTERN = /^[A-Za-z0-9_.\-:]{1,128}$/

export function isValidRouteId(value: string): boolean {
  return value !== '.' && !value.includes('..') && ROUTE_ID_PATTERN.test(value)
}

export function isSystemZoneRecord(zone: { name?: string | null; slug?: string | null }): boolean {
  const name = (zone.name ?? '').trim().toLowerCase()
  const slug = (zone.slug ?? '').trim().toLowerCase()
  return name.startsWith(SYSTEM_ZONE_NAME_PREFIX) || slug.startsWith(SYSTEM_ZONE_SLUG_PREFIX)
}

export function isApprovalDecisionPath(method: string, url: string): boolean {
  if (method.toUpperCase() !== 'POST') return false
  const path = url.split('?')[0].replace(/\/+$/, '')
  return /^\/v1\/zones\/[^/]+\/approvals\/[^/]+\/(approve|reject)$/.test(path)
}

export function isSecretReadPath(method: string, url: string): boolean {
  const verb = method.toUpperCase()
  if (verb !== 'GET' && verb !== 'HEAD') return false
  const path = url.split('?')[0].replace(/\/+$/, '')
  return (
    /^\/v1\/zones\/[^/]+\/applications\/[^/]+\/client-secret$/.test(path) || /^\/v1\/zones\/[^/]+\/workloads\/[^/]+\/secret$/.test(path)
  )
}
