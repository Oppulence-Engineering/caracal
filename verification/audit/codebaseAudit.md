# Caracal Comprehensive Codebase Audit

**Audit Date:** 2026-12-06  
**Methodology:** Six independent parallel codebase auditors inspected actual implementation files (not docs or filenames) across all apps, Go services, multi-language SDK packages, PostgreSQL migrations, Redis/Docker/Helm/Tofu infrastructure, and CI workflows.

## 1. Identified Golden Paths (14 Canonical Paths)

All 14 golden paths are canonically registered and mechanically validated in `verification/registry/goldenPaths.json`:

1. **GP-AUTH-001** — Operator authentication, registration, allowlist admission/lock/removal, and session lifecycle (`apps/auth`, `apps/web`).
2. **GP-AUTH-002** — Console BFF proxy, derived proxy credentials, per-account assertions, diagnostics redaction, and coordinator zone access (`apps/auth`, `apps/api`, `packages/serverCore`).
3. **GP-API-001** — Zone lifecycle, DCR shutdown, reserved system zone (`caracal.sys/`), and tenant isolation (`apps/api`, `infra/postgres`).
4. **GP-API-002** — Application, workload, provider, resource, and sealed secret custody management (`apps/api`, `packages/serverCore`).
5. **GP-API-003** — Rego data-document validation, immutable policy/policy-set versioning, STS simulation, activation, and invalidation (`apps/api`, `services/sts`).
6. **GP-API-004** — Delegated grants, subject revocation kill-switch, step-up approvals, and webhook notification delivery (`apps/api`, `services/sts`).
7. **GP-API-005** — Operator governed execution, `/v1/control/invoke`, and generation-fenced transactional outbox dispatch (`apps/api`, `packages/engine`).
8. **GP-COORD-001** — Agent session (`task`/`service`) & service-lease lifecycle, heartbeats, and subtree suspension/termination (`apps/coordinator`).
9. **GP-COORD-002** — Delegation graph attenuation, cycle rejection, monotonic graph epochs, and cascade revocation (`apps/coordinator`).
10. **GP-COORD-003** — Invocation state machine, canonical idempotency receipts, and background sweepers (`apps/coordinator`).
11. **GP-STS-001** — RFC 8693 token exchange (5 sub-flows), OPA decision contract, step-up holds, and workload runtime credentials (`services/sts`).
12. **GP-GW-001** — Gateway enforcement proxy, JWKS verification, revocation snapshot/stream, JTI replay guard, SSRF checks, and streaming truncation (`services/gateway`).
13. **GP-AUDIT-001** — Tamper-evident audit stream ingestion, hash-chained PostgreSQL writer, tamper sweep, Parquet archival, and retention (`services/audit`, `packages/adminAudit`).
14. **GP-SDK-001** — Multi-language SDK mandate verification (`TS`/`Go`/`Python`), revocation backends, framework adapters, and governed runtime/agent launch (`packages/*`, `apps/runtime`).

## 2. Resolved Critical & High-Severity Audit Findings (15 Fixed in This Initiative)

All 15 resolved findings (`RISK-001` through `RISK-015` in `verification/audit/riskInventory.json`) were fixed at the canonical owner layer and locked down with permanent positive and negative regression tests:

- **RISK-001 (Critical)**: Account-bound Console BFF requests no longer escalate to the unbound bootstrap admin token on `401`, and `apps/api/src/auth.ts` now enforces `x-caracal-account` verification whenever the header is present (even on bootstrap actors).
- **RISK-002 (High)**: `apps/auth/src/console.ts` now redacts `DoctorReport` before storing in `diagnosticsCache`, eliminating unredacted internal URL leaks on cache hits.
- **RISK-003 (High)**: `handleControlToken` now validates `zoneId`/`keyId` via canonical `isValidRouteId` and confines upstream URLs via `safeTarget(..., '/v1/')`, closing the `..` path traversal vulnerability.
- **RISK-004 (High)**: `apps/auth/src/allowlist.ts` now fails closed on unreadable/corrupt allowlist files regardless of `openRegistration`, normalizes JSON keys to lowercase, and guards emails lacking `@`.
- **RISK-005 (High)**: `apps/coordinator/src/routes/delegations.ts` now fails closed (`403 parent_delegation_not_active`) when `parent_edge_id` is supplied on a lapsed parent edge, and prevents resource widening via extra `constraints.resources`.
- **RISK-006 (High)**: `apps/coordinator/src/routes/invocations.ts` and `deadline-enforcer.ts` now allow canceling retryable `failed` invocations, resolve overdue `cancel_requested` invocations to `canceled` (eliminating permanent wedge), and accept active `service` sessions.
- **RISK-007 (High)**: `apps/api/src/auth.ts` excludes canonical `isSecretReadPath` endpoints from `isReadOnlyRequest`, preventing `read` and `approve` tokens from extracting plaintext client/workload secrets.
- **RISK-008 (High)**: `apps/api/src/rego.ts` now detects indexed/ref-head rule heads (`result["decision"] := ...`, `result.decision := ...`).
- **RISK-009 (Medium)**: `apps/api/src/routes/zone-events.ts` passes `[q.label]` as parameterized `$N::text[]` instead of string-interpolated PostgreSQL array literals.
- **RISK-010 (High)**: Fixed 3-language SDK parity bugs across Go (`readStringSlice`, `HasGraphEpoch` epoch-0 enforcement, `ExtractBearer` leading whitespace) and Python (`verify_config` empty `scope: ""`), backed by cross-language differential tests.
- **RISK-011 (High)**: `services/sts/internal/runmanifest.go` now routes dummy Argon2id verification through `verifiedSecretCache.verifyDummy` under the bounded concurrency semaphore.
- **RISK-012 (High)**: `services/sts/internal/exchange.go` now uses `result.Bundle` after `s.opa.Evaluate` for audit/approval binding and enforces `sameApprovalPolicy` on approval retries.
- **RISK-013 (Medium)**: `services/gateway/internal/proxy.go` re-checks revocation anchors after `src.Read(buf)` before flushing chunks to clients.
- **RISK-014 (Medium)**: `apps/web/src/platform/api/client.ts` invokes `interceptDeploymentDenial` inside `requestList()`.
- **RISK-015 (Medium)**: `tests/typescript/fuzz/api/exchange-inputs.test.ts` now forbids HTTP `5xx` responses and targets real zone-scoped API routes.

## 3. Canonical Source-of-Truth Consolidations Completed

Moved shared security and clock primitives into `@caracalai/server-core` and deleted duplicate copies:
- `ACCOUNT_ASSERTION_HEADER` (`packages/serverCore/ts/src/accountAssertion.ts`) — removed duplicates in `apps/auth/src/console.ts`, `apps/api/src/auth.ts`.
- `SYSTEM_ZONE_NAME_PREFIX`, `SYSTEM_ZONE_SLUG_PREFIX`, `isSystemZoneRecord`, `isApprovalDecisionPath`, `isSecretReadPath`, `ROUTE_ID_PATTERN`, `isValidRouteId` (`packages/serverCore/ts/src/zonePolicy.ts`) — removed duplicates across `apps/auth`, `apps/api`, `apps/coordinator`.
- `redisTimeMs`, `redisMinuteBucket` (`packages/serverCore/ts/src/redisTime.ts`) — removed byte-for-byte duplicates in `apps/api/src/redis.ts` and `apps/coordinator/src/redis.ts`.

## 4. Prioritized Open Risks & Documented Verification Limitations

Nine structural/schema risks (`RISK-016` through `RISK-024`) remain explicitly tracked in `verification/audit/riskInventory.json`:
- **Schema/Migration-gated (`RISK-016`, `RISK-017`)**: Adding missing Postgres grants for `caracalcoordinator` and missing RLS policies on `workloads`, `notification_sinks`, `notification_deliveries`, and `operator_conversation_counters` requires a new forward migration (`0005`) once `0004` is frozen (since `validateMigrations.sh` enforces at most one open migration pair).
- **Live Infrastructure Limits**: Full Docker Compose / Kubernetes Helm / live PostgreSQL + Redis E2E tests cannot execute inside environments lacking a running Docker daemon or live Postgres/Redis instance; static migration checks, deterministic unit/integration/concurrency/security/formal/mutation suites execute deterministically everywhere, while live infra suites remain gated in CI (`postgres`, `e2e`, `helmInstall`).
- **Platform-Level Controls**: GitHub branch protection, merge queues, and admin bypass restrictions exist at the GitHub repository settings level outside git-tracked files; `.github/CODEOWNERS` and `scripts/checkVerificationIntegrity.mjs` enforce repository-level protection, while platform-level admin bypass remains explicitly documented.
