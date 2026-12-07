\* Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
\* Caracal, a product of Garudex Labs
\*
\* Formal behavioral specification of Caracal's generation-fenced transactional outbox
\* (apps/api/src/outbox.ts). Models lease acquisition, attempts generation fencing,

---- MODULE OutboxFencing ----
\* lease expiry, concurrent worker re-claim, stale ack rejection, and dead-letter terminal state.

EXTENDS Naturals

CONSTANTS Workers, MaxAttempts

VARIABLES status, attempts, lockOwner, leaseExpired, workerClaims, publishedCount

Statuses == {"pending", "dispatched", "dead"}

Init ==
  /\ status = "pending"
  /\ attempts = 0
  /\ lockOwner = 0
  /\ leaseExpired = TRUE
  /\ workerClaims = [w \in Workers |-> 0]
  /\ publishedCount = 0

Claim(w) ==
  /\ status = "pending"
  /\ leaseExpired = TRUE
  /\ attempts < MaxAttempts
  /\ attempts' = attempts + 1
  /\ lockOwner' = w
  /\ leaseExpired' = FALSE
  /\ workerClaims' = [workerClaims EXCEPT ![w] = attempts + 1]
  /\ UNCHANGED <<status, publishedCount>>

ExpireLease ==
  /\ status = "pending"
  /\ leaseExpired = FALSE
  /\ leaseExpired' = TRUE
  /\ UNCHANGED <<status, attempts, lockOwner, workerClaims, publishedCount>>

FencedAck(w) ==
  /\ status = "pending"
  /\ lockOwner = w
  /\ workerClaims[w] = attempts
  /\ status' = "dispatched"
  /\ publishedCount' = publishedCount + 1
  /\ UNCHANGED <<attempts, lockOwner, leaseExpired, workerClaims>>

FencedFail(w) ==
  /\ status = "pending"
  /\ lockOwner = w
  /\ workerClaims[w] = attempts
  /\ status' = IF attempts >= MaxAttempts THEN "dead" ELSE "pending"
  /\ leaseExpired' = TRUE
  /\ UNCHANGED <<attempts, lockOwner, workerClaims, publishedCount>>

Next ==
  \/ \E w \in Workers : Claim(w)
  \/ ExpireLease
  \/ \E w \in Workers : FencedAck(w)
  \/ \E w \in Workers : FencedFail(w)

\* Safety Invariants
StaleWorkerNeverAcks == publishedCount <= 1
TerminalDispatchedImmutable == (status = "dispatched" => publishedCount = 1)
AttemptsBounded == attempts <= MaxAttempts
====
