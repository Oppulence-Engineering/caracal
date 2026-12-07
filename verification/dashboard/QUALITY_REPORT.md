# Caracal Engineering Quality Dashboard

Generated: `2026-12-07T07:21:22.782Z` (duration: 976ms)

## 1. Measured Guarantees (Executed Locally & in CI)

| Metric | Status / Value |
|---|---|
| Registered Golden Paths | 14 (14 protected across unit/integration/contract/e2e) |
| Registered Business Invariants | 20 (20 with positive + negative tests) |
| Permanent Registered Regressions | 15 (15 audit risks resolved) |
| Registry & Critical File Validation | PASS (0 unregistered critical files) |
| Architectural ADR Enforcement | PASS (406 files checked, 0 violations) |
| Formal TLA+ / State-Space Verification | PASS (4/4 specs, 1750 states explored) |
| Static Database Migration Safety | PASS |
| Verification Infrastructure Integrity | PASS (0 violations) |
| Mutation Testing Score | 100% (15/15 killed, 0 survivors) |
| Performance Budget Violations | 0 violations across 6 budgets |
| Change-Impact Analysis Accuracy | PASS |

## 2. Inferred Coverage (Ephemeral CI Infrastructure)

- **Live E2E**: tests/typescript/e2e/protected-resource.mjs, tests/typescript/e2e/agent-launch.mjs, tests/go/e2e/sts_exchange_test.go
- **Live Postgres Integration**: tests/typescript/integration/api/postgres-migrations.test.ts, tests/typescript/integration/api/postgres-reliability.test.ts, tests/typescript/integration/postgres/schema.test.ts
- Live PostgreSQL, Redis, Docker Compose, and Kubernetes Helm E2E suites execute in GitHub Actions jobs (postgres, e2e, helmInstall) where ephemeral infrastructure is provisioned.

## 3. Unverified Behavior & Prioritized Open Gaps

- **Golden paths with prose audit spec instead of TLA+ model**: GP-AUTH-001, GP-AUTH-002, GP-API-001, GP-API-002, GP-API-003, GP-COORD-001, GP-GW-001, GP-AUDIT-001, GP-SDK-001
- **Open prioritized audit risks (9)**:
  - **RISK-016** (high, `infra/postgres + apps/coordinator`): Stock schema grants lack DELETE on delegation_edges/caracal_outbox and UPDATE on applications for caracalcoordinator
  - **RISK-017** (high, `infra/postgres + apps/api`): Missing PostgreSQL RLS policies on workloads, notification_sinks, notification_deliveries, and operator_conversation_counters
  - **RISK-018** (high, `apps/api`): BuiltinSecretBackend queries outer DB pool inside withTransaction causing potential pool self-deadlock and non-atomic secret custody
  - **RISK-019** (high, `services/audit`): RehashChains executes UPDATE audit_events without UPDATE grant on caracalaudit, and s3-bucket-policy.json denies all PutObject
  - **RISK-020** (high, `services/sts`): STS Redis stream consumers replay pending entries only at startup and lack periodic PEL reaper
  - **RISK-021** (medium, `apps/api + apps/coordinator`): Two separate outbox tables (event_outbox vs caracal_outbox) with different locking semantics
  - **RISK-022** (medium, `apps/coordinator`): GET /metrics auth conflict between OPERATOR_TOKEN_PATHS and METRICS_BEARER in published mode
  - **RISK-023** (medium, `apps/api`): Zone-scoped admin tokens on POST /v1/policies/validate fail RLS on admin_audit_events (zone_id = NULL) and notification fan-out can drop events
  - **RISK-024** (medium, `packages/adminAudit`): Admin audit hashes JSON.stringify(payloadJson) before PostgreSQL jsonb key reordering
- **Platform & environment limitations**:
  - GitHub repository branch protection, merge queues, and admin bypass controls are configured in GitHub Settings outside git-tracked files.
  - Full browser visual screenshot diffing requires a live running web+auth+api stack.
