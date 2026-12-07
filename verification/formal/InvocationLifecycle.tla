\* Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
\* Caracal, a product of Garudex Labs
\*
\* Formal behavioral specification of Caracal's invocation execution state machine
\* (apps/coordinator/src/routes/invocations.ts, apps/coordinator/src/jobs/deadline-enforcer.ts).

---- MODULE InvocationLifecycle ----
\* Models valid/forbidden transitions, retry attempt bounds, cancellation, and
\* deadline liveness (including overdue cancel_requested -> canceled).

EXTENDS Naturals

CONSTANTS MaxAttempts

VARIABLES status, attempts, idempotencyRecorded

States == {"pending", "running", "cancel_requested", "succeeded", "failed", "timed_out", "canceled"}
TerminalStates == {"succeeded", "timed_out", "canceled"}

Init ==
  /\ status = "pending"
  /\ attempts = 0
  /\ idempotencyRecorded = TRUE

Start ==
  /\ status \in {"pending", "failed"}
  /\ attempts < MaxAttempts
  /\ status' = "running"
  /\ attempts' = attempts + 1
  /\ UNCHANGED idempotencyRecorded

Cancel ==
  /\ status \in {"pending", "running", "failed"}
  /\ status' = IF status \in {"pending", "failed"} THEN "canceled" ELSE "cancel_requested"
  /\ UNCHANGED <<attempts, idempotencyRecorded>>

CompleteSuccess ==
  /\ status \in {"running", "cancel_requested"}
  /\ status' = "succeeded"
  /\ UNCHANGED <<attempts, idempotencyRecorded>>

CompleteFailure ==
  /\ status \in {"running", "cancel_requested"}
  /\ status' = "failed"
  /\ UNCHANGED <<attempts, idempotencyRecorded>>

DeadlineExpire ==
  /\ status \in {"running", "cancel_requested"}
  /\ status' = IF status = "cancel_requested"
               THEN "canceled"
               ELSE IF attempts < MaxAttempts THEN "failed" ELSE "timed_out"
  /\ UNCHANGED <<attempts, idempotencyRecorded>>

Next == Start \/ Cancel \/ CompleteSuccess \/ CompleteFailure \/ DeadlineExpire

\* Safety Invariants
TypeOK == status \in States /\ attempts \in 0..MaxAttempts /\ idempotencyRecorded = TRUE
AttemptsBounded == attempts <= MaxAttempts
NoTerminalEscape == status \in TerminalStates => status' = status
CancelRequestedProgress == status = "cancel_requested" => ENABLED (CompleteSuccess \/ CompleteFailure \/ DeadlineExpire)
====
