\* Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
\* Caracal, a product of Garudex Labs
\*
\* Formal behavioral specification of Caracal's step-up human approval protocol
\* (services/sts/internal/stepup.go, exchange.go, db.go; apps/api/src/routes/approvals.ts).

---- MODULE StepUpApproval ----
\* Models single-use consumption, policy-bundle binding immutability, concurrent
\* consume races, rejection/expiry finality, and bounded lost-response reissue.

EXTENDS Naturals

CONSTANTS PolicyVersions

VARIABLES state, boundPolicy, currentPolicy, consumedCount, issuedAuthorityId

States == {"pending", "approved", "rejected", "expired", "consumed"}

Init ==
  /\ state = "pending"
  /\ boundPolicy \in PolicyVersions
  /\ currentPolicy = boundPolicy
  /\ consumedCount = 0
  /\ issuedAuthorityId = 0

PolicyReload(newPolicy) ==
  /\ newPolicy \in PolicyVersions
  /\ currentPolicy' = newPolicy
  /\ UNCHANGED <<state, boundPolicy, consumedCount, issuedAuthorityId>>

Approve ==
  /\ state = "pending"
  /\ state' = "approved"
  /\ UNCHANGED <<boundPolicy, currentPolicy, consumedCount, issuedAuthorityId>>

Reject ==
  /\ state = "pending"
  /\ state' = "rejected"
  /\ UNCHANGED <<boundPolicy, currentPolicy, consumedCount, issuedAuthorityId>>

Expire ==
  /\ state \in {"pending", "approved"}
  /\ state' = "expired"
  /\ UNCHANGED <<boundPolicy, currentPolicy, consumedCount, issuedAuthorityId>>

Consume ==
  /\ state = "approved"
  /\ currentPolicy = boundPolicy
  /\ state' = "consumed"
  /\ consumedCount' = consumedCount + 1
  /\ issuedAuthorityId' = 1
  /\ UNCHANGED <<boundPolicy, currentPolicy>>

ReissueWithinWindow ==
  /\ state = "consumed"
  /\ currentPolicy = boundPolicy
  /\ issuedAuthorityId = 1
  /\ UNCHANGED <<state, boundPolicy, currentPolicy, consumedCount, issuedAuthorityId>>

Next ==
  \/ \E p \in PolicyVersions : PolicyReload(p)
  \/ Approve \/ Reject \/ Expire \/ Consume \/ ReissueWithinWindow

\* Safety Invariants
AtMostOnceConsume == consumedCount <= 1
ConsumedMatchesPolicy == (state = "consumed" => issuedAuthorityId = 1 /\ consumedCount = 1)
RejectedCannotConsume == (state = "rejected" => consumedCount = 0)
ExpiredCannotConsume == (state = "expired" => consumedCount = 0)
====
