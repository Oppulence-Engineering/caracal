# Production Incident Regression Loop

Every confirmed production defect, security vulnerability, or high-severity audit finding MUST produce a permanent improvement to Caracal's verification system. Fixing only the reported symptom is insufficient.

## Mandatory 9-Step Workflow

1. **Reproduce the defect** deterministically in an isolated test or formal model.
2. **Identify the root cause** and classify the underlying defect class (e.g., authorization fallback bypass, missing state-machine transition, cross-language claim drift, SQL interpolation, unfenced concurrency update).
3. **Write a failing regression test** (or defective formal counterexample) that fails against the defective implementation.
4. **Correct the implementation** at the canonical owner layer without weakening existing guarantees.
5. **Demonstrate that the regression test passes** alongside all impacted golden path verification tiers.
6. **Determine why existing verification missed the defect** (e.g., mocked DB hiding RLS/SQL bugs, static fixture instead of cross-language differential test, missing mutation target, permissive `statusCode < 600` assertion).
7. **Audit sibling modules exposed to the same defect class** across `apps/*`, `services/*`, and all three SDK languages (`TS`, `Go`, `Python`).
8. **Extend verification across sibling modules** (tests, architectural rules in `scripts/checkArchitecture.mjs`, mutation targets, or formal models) to prevent the entire class of failure.
9. **Register the regression** in `verification/registry/regressions.json` linked to the affected golden paths (`verification/registry/goldenPaths.json`) and invariants (`verification/registry/invariants.json`).

## Mechanical Enforcement

- `scripts/validateVerificationRegistry.mjs` validates that every entry in `verification/registry/regressions.json` references existing regression tests, golden paths, and invariants.
- `scripts/checkVerificationIntegrity.mjs` prevents silent deletion or skipping of registered regression tests.
- Enforced by [ADR-011](../docs/adr/ADR-011.md).
