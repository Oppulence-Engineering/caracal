# Verification Directory Instructions

- Applies only to `verification/`, which holds Caracal's canonical golden path registry, business invariant registry, formal specifications, dependency graph, mutation targets, performance budgets, integrity baselines, audit inventory, and quality reports.
- Every file referenced from `verification/registry/*.json` or `verification/formal/specMapping.json` must exist on disk and pass `node scripts/validateVerificationRegistry.mjs`.
- Every mutation target in `verification/mutation/targets.json` and performance budget in `verification/performance/budgets.json` must be enforced by executable verification scripts.
- Must not delete registered golden paths, invariants, regression entries, or negative formal models without explicit ADR and CODEOWNERS approval.
- Must not lower coverage, mutation, or performance thresholds in `verification/integrity/baseline.json` to make a failing change pass CI.
