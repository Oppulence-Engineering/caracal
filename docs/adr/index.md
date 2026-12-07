# Caracal Core Architectural Decision Records

These ADRs establish the binding architectural laws of Caracal. Every mechanically verifiable law is enforced in CI by `scripts/checkArchitecture.mjs`, `scripts/validateVerificationRegistry.mjs`, `scripts/checkVerificationIntegrity.mjs`, `scripts/verifyFormalSpecs.mjs`, `scripts/verifyMigrationsStatic.mjs`, and `scripts/validateWorkflows.mjs`.

| ADR | Title | Primary Mechanical Enforcement |
|---|---|---|
| [ADR-001](./ADR-001.md) | One Canonical Implementation Per Business Capability | `scripts/checkArchitecture.mjs` (duplicate canonical logic & symbol checks) |
| [ADR-002](./ADR-002.md) | One Authoritative Owner Per Concept | `scripts/validateVerificationRegistry.mjs` (unique canonical owner check) |
| [ADR-003](./ADR-003.md) | Explicit Architectural Module Boundaries | `scripts/buildDependencyGraph.mjs`, `scripts/checkArchitecture.mjs` |
| [ADR-004](./ADR-004.md) | Business Invariant Preservation Across All Entry Points | `verification/registry/invariants.json`, `scripts/validateVerificationRegistry.mjs` |
| [ADR-005](./ADR-005.md) | Golden Path Registry and Multi-Layer Verification | `verification/registry/goldenPaths.json`, `scripts/changeImpact.mjs` |
| [ADR-006](./ADR-006.md) | Specification-to-Implementation Conformance | `verification/formal/`, `scripts/verifyFormalSpecs.mjs` |
| [ADR-007](./ADR-007.md) | Database Integrity, RLS, and Expand-Only Migrations | `scripts/verifyMigrationsStatic.mjs`, `infra/postgres/scripts/validateMigrations.sh` |
| [ADR-008](./ADR-008.md) | Authorization and Tenant Isolation at Trusted Boundaries | `tests/typescript/security/goldenPaths/`, `apps/api/src/auth.ts`, `apps/auth/src/console.ts` |
| [ADR-009](./ADR-009.md) | Idempotency, Lease Fencing, and Concurrency Correctness | `tests/typescript/unit/verification/concurrency.test.ts`, formal specs |
| [ADR-010](./ADR-010.md) | Cross-Language SDK Parity and Backward Compatibility | `tests/typescript/contract/interoperability/parity.test.ts` |
| [ADR-011](./ADR-011.md) | Mandatory Permanent Regression Tests for Confirmed Defects | `verification/registry/regressions.json`, `governance/INCIDENT_REGRESSION_LOOP.md` |
| [ADR-012](./ADR-012.md) | Verification Infrastructure Integrity and Anti-Weakening | `scripts/checkVerificationIntegrity.mjs`, `.github/CODEOWNERS` |
| [ADR-013](./ADR-013.md) | Safe Dependency and Supply-Chain Management | `scripts/checkToolchain.mjs`, `scripts/runGoAudit.mjs`, `scripts/checkPythonDependencies.py` |
