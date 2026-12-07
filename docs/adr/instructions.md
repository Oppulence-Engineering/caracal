# ADRs Directory Instructions

- Applies only to `docs/adr/`, which holds Caracal's foundational architectural decision records.
- Every ADR must state the architectural law, rationale, violations, mechanical enforcement mechanism, enforcement test locations, and change authorization process.
- Every ADR ID must match the pattern `ADR-NNN` and be referenced from `verification/registry/goldenPaths.json` and `scripts/checkArchitecture.mjs` where mechanically enforced.
- Must not delete or weaken an existing ADR without explicit architectural review and CODEOWNERS approval.
- Must not introduce unenforceable prose-only rules when a static, structural, or test check can enforce the law.
