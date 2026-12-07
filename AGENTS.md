# Caracal Agent Instructions

This repository's existing engineering rules, conventions, and directory-specific standards remain authoritative and MUST be read and followed alongside the verification rules below:

- [`.claude/CLAUDE.md`](.claude/CLAUDE.md) — Ponytail minimal-change guidance and `code-review-graph` usage.
- `.claude/rules/` & `.github/instructions/` — Naming (`CamelCase`), mandatory Garudex Labs file header, legacy-code elimination, product isolation, SDK 3-language parity (`TS`/`Go`/`Python`), command architecture, web console naming universe, and directory `instructions.md` standards.
- Directory `instructions.md` files — Every non-trivial directory's local architectural rules.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Toolchain, testing, and PR policy.

## Mandatory Golden Path Protection and Regression Verification

This section establishes binding, mechanically enforced verification requirements for every developer and AI coding agent modifying Caracal.

### Authoritative Verification Sources of Truth

- **Golden Path Registry**: [`verification/registry/goldenPaths.json`](verification/registry/goldenPaths.json) (validated by `node scripts/validateVerificationRegistry.mjs`)
- **Business Invariant Registry**: [`verification/registry/invariants.json`](verification/registry/invariants.json)
- **Permanent Regression Registry**: [`verification/registry/regressions.json`](verification/registry/regressions.json)
- **Formal Behavioral Specifications & Mapping**: [`verification/formal/`](verification/formal/) and [`verification/formal/specMapping.json`](verification/formal/specMapping.json) (verified by `node scripts/verifyFormalSpecs.mjs`)
- **Core Architectural ADRs**: [`docs/adr/index.md`](docs/adr/index.md) (`ADR-001` through `ADR-013`, enforced by `node scripts/checkArchitecture.mjs`)
- **Dependency Graph**: [`verification/graph/dependencyGraph.json`](verification/graph/dependencyGraph.json) (`node scripts/buildDependencyGraph.mjs --check`)
- **Change-Impact Analysis Engine**: [`scripts/changeImpact.mjs`](scripts/changeImpact.mjs)
- **Mutation Testing**: [`verification/mutation/targets.json`](verification/mutation/targets.json) (`node scripts/runMutationTests.mjs`)
- **Performance Budgets**: [`verification/performance/budgets.json`](verification/performance/budgets.json) (`node scripts/verifyPerformanceBudgets.mjs`)
- **Database Migration Safety**: [`scripts/verifyMigrationsStatic.mjs`](scripts/verifyMigrationsStatic.mjs) and [`infra/postgres/scripts/validateMigrations.sh`](infra/postgres/scripts/validateMigrations.sh)
- **Production Incident Regression Loop**: [`governance/INCIDENT_REGRESSION_LOOP.md`](governance/INCIDENT_REGRESSION_LOOP.md)
- **Verification Integrity Guard**: [`scripts/checkVerificationIntegrity.mjs`](scripts/checkVerificationIntegrity.mjs) and [`verification/integrity/baseline.json`](verification/integrity/baseline.json)
- **Engineering Quality Dashboard**: [`verification/dashboard/QUALITY_REPORT.md`](verification/dashboard/QUALITY_REPORT.md) (`node scripts/generateQualityDashboard.mjs`)

### What Constitutes Completed Work

Work is complete ONLY when:
1. Change-impact analysis (`node scripts/changeImpact.mjs`) has identified every direct and transitive impacted golden path, invariant, formal specification, and CI tier.
2. All required verification commands for the selected tier pass with actual execution evidence.
3. No business invariant, architectural law, formal model invariant, mutation baseline, performance budget, or verification integrity check has been violated or weakened.
4. Any new critical functionality is registered in `verification/registry/goldenPaths.json`, and any confirmed defect has a permanent regression test registered in `verification/registry/regressions.json`.

### Mandatory Pre-Implementation Workflow

Before modifying application code, every coding agent MUST:
1. Read `AGENTS.md`, `.claude/CLAUDE.md`, `.claude/rules/*`, and applicable directory `instructions.md` files.
2. Consult `verification/registry/goldenPaths.json`.
3. Identify affected golden paths, including transitive dependencies (`node scripts/changeImpact.mjs --files <comma-separated-paths>`).
4. Read applicable ADRs in `docs/adr/`.
5. Identify every business invariant in `verification/registry/invariants.json` that must remain true.
6. Inspect existing formal specs (`verification/formal/`) and regression tests (`verification/registry/regressions.json`).
7. Determine the required verification tier and commands.
8. Determine whether the change introduces a new critical path or modifies an existing golden path.

### Mandatory Implementation Requirements

During implementation, every coding agent MUST:
- Preserve all registered business invariants across every entry point (never rely on UI-only checks).
- Use canonical implementations (`@caracalai/server-core`, `@caracalai/core`, etc.) rather than duplicating security or protocol logic (`ADR-001`).
- Maintain explicit architectural module boundaries (`ADR-003`).
- Update formal specifications (`verification/formal/*.tla` and `specMapping.json`) when state-machine behavior intentionally changes (`ADR-006`).
- Add permanent regression tests for every confirmed defect following `governance/INCIDENT_REGRESSION_LOOP.md` (`ADR-011`).
- Add positive, negative, boundary, concurrency, and failure-case tests where applicable.
- Register newly introduced critical files/paths in `verification/registry/goldenPaths.json`.
- Preserve authorization, tenant isolation, cross-language SDK parity (`TS`/`Go`/`Python`), and database integrity.
- Investigate and fix the root cause of verification failures instead of weakening checks.

### Mandatory Post-Implementation Workflow

Before declaring any task complete, every coding agent MUST:
1. Run change-impact analysis: `node scripts/changeImpact.mjs`
2. Run Tier 0 verification:
   - `node scripts/validateVerificationRegistry.mjs`
   - `node scripts/buildDependencyGraph.mjs --check`
   - `node scripts/checkArchitecture.mjs`
   - `node scripts/checkVerificationIntegrity.mjs`
3. Run Tier 1–3 verification required by impact analysis:
   - Formal specs: `node scripts/verifyFormalSpecs.mjs`
   - Migration safety: `node scripts/verifyMigrationsStatic.mjs`
   - Performance budgets: `node scripts/verifyPerformanceBudgets.mjs`
   - Mutation testing (when golden path logic changes): `node scripts/runMutationTests.mjs`
   - Affected workspace builds, lint, typecheck, style (`pnpm run style`), and test suites (`pnpm run test:typescript`, `pnpm run test:go`, `pnpm run test:python`).
4. Verify existing protected behavior remains intact and new behavior is covered by positive and negative tests.
5. Inspect the final `git diff` for unintended changes and confirm no verification mechanism has been weakened.
6. Provide concrete execution evidence (commands run and observed outcomes) and explicitly disclose any tests that could not be executed or guarantees that could not be established.

### How to Handle Specific Workflows

- **Introducing new functionality**: Identify the canonical owner, register the golden path/files in `verification/registry/goldenPaths.json`, declare invariants in `verification/registry/invariants.json`, add positive/negative/failure/authorization tests, and regenerate `verification/graph/dependencyGraph.json`.
- **Addressing a regression**: Follow all 9 steps in `governance/INCIDENT_REGRESSION_LOOP.md`, fix the class of defect across sibling modules, and register the permanent test in `verification/registry/regressions.json`.
- **Resolving an architectural violation**: Read the cited `[ADR-XXX]` in `docs/adr/`, move shared logic to the canonical lower layer, and re-run `node scripts/checkArchitecture.mjs`. Never suppress or bypass enforcement.

### Protected Verification Files

The following paths are protected by `scripts/checkVerificationIntegrity.mjs` and `.github/CODEOWNERS` and MUST NOT be weakened without explicit, independently reviewed authorization:
- `AGENTS.md`, `.claude/CLAUDE.md`
- `verification/**`
- `docs/adr/**`
- `scripts/validateVerificationRegistry.mjs`, `scripts/checkArchitecture.mjs`, `scripts/changeImpact.mjs`, `scripts/verifyFormalSpecs.mjs`, `scripts/verifyMigrationsStatic.mjs`, `scripts/verifyPerformanceBudgets.mjs`, `scripts/runMutationTests.mjs`, `scripts/checkVerificationIntegrity.mjs`, `scripts/validateWorkflows.mjs`
- `vitest.config.ts`, `eslint.config.js`, `.github/workflows/test.yml`, `.github/workflows/verification.yml`, `.github/CODEOWNERS`

### Prohibited Agent Behavior

Agents MUST NOT:
- Skip required verification or disable failing tests (`.skip`, `.only`, `xit`, `t.Skip`, `pytest.mark.skip`).
- Remove assertions or replace meaningful tests with superficial tests (e.g. accepting HTTP `5xx`).
- Modify snapshots solely to suppress failures.
- Reduce coverage, mutation, or performance thresholds without explicit authorization.
- Add blanket lint-disable or type-check suppression comments (`eslint-disable`, `@ts-ignore`, `@ts-expect-error`) to silence failures.
- Introduce bypass flags, remove registered golden paths/invariants, alter verification scripts to circumvent failures, or modify CI workflows to exclude impacted checks.
- Claim verification succeeded without concrete execution evidence.
- Remove, shorten, or ignore existing instructions in `AGENTS.md`, `.claude/CLAUDE.md`, `.claude/rules/`, `.github/instructions/`, or directory `instructions.md` files.
