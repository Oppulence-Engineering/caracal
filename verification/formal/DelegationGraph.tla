\* Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
\* Caracal, a product of Garudex Labs
\*
\* Formal behavioral specification of Caracal's delegation graph lifecycle
\* (apps/coordinator/src/routes/delegations.ts, delegationEpochs.ts, services/sts/internal/db.go).
\* Models attenuation, transitive acyclicity, monotonic epoch updates, lapsed parent rejection,
\* and transitive cascade revocation.

---- MODULE DelegationGraph ----

EXTENDS Naturals, FiniteSets

CONSTANTS Sessions, Scopes, MaxHops

VARIABLES
  edges,         \* Set of records: [id, src, dst, parent, scopes, hops, active]
  epoch,         \* Monotonic delegation graph epoch (Nat)
  nextId         \* Monotonic edge identifier

vars == <<edges, epoch, nextId>>

ActiveEdges == { e \in edges : e.active }

RECURSIVE ReachableBounded(_, _, _)
ReachableBounded(u, v, k) ==
  IF k = 0 THEN FALSE
  ELSE \/ \E e \in ActiveEdges : e.src = u /\ e.dst = v
       \/ \E e \in ActiveEdges : e.src = u /\ ReachableBounded(e.dst, v, k - 1)

Reachable(u, v) == ReachableBounded(u, v, Cardinality(Sessions))

RECURSIVE DescendsFromBounded(_, _, _)
DescendsFromBounded(childId, ancestorId, k) ==
  IF k = 0 THEN FALSE
  ELSE \/ childId = ancestorId
       \/ \E e \in edges : e.id = childId /\ e.parent # 0 /\ DescendsFromBounded(e.parent, ancestorId, k - 1)

DescendsFrom(childId, ancestorId) == DescendsFromBounded(childId, ancestorId, Cardinality(edges) + 1)

Init ==
  /\ edges = {}
  /\ epoch = 0
  /\ nextId = 1

CreateRootEdge(src, dst, sc, hops) ==
  /\ src \in Sessions /\ dst \in Sessions /\ src # dst
  /\ sc \subseteq Scopes /\ sc # {}
  /\ hops \in 1..MaxHops
  /\ ~\E p \in ActiveEdges : p.dst = src
  /\ ~Reachable(dst, src)
  /\ edges' = edges \cup {[id |-> nextId, src |-> src, dst |-> dst, parent |-> 0, scopes |-> sc, hops |-> hops, active |-> TRUE]}
  /\ epoch' = epoch + 1
  /\ nextId' = nextId + 1

CreateChildEdge(parentId, dst, sc, hops) ==
  /\ \E p \in ActiveEdges :
       /\ p.id = parentId
       /\ dst \in Sessions /\ p.dst # dst
       /\ sc \subseteq p.scopes /\ sc # {}
       /\ p.hops > 1 /\ hops \in 1..(p.hops - 1)
       /\ ~Reachable(dst, p.dst)
       /\ edges' = edges \cup {[id |-> nextId, src |-> p.dst, dst |-> dst, parent |-> p.id, scopes |-> sc, hops |-> hops, active |-> TRUE]}
  /\ epoch' = epoch + 1
  /\ nextId' = nextId + 1

RevokeEdge(edgeId) ==
  /\ \E e \in ActiveEdges : e.id = edgeId
  /\ edges' = { IF DescendsFrom(x.id, edgeId) THEN [x EXCEPT !.active = FALSE] ELSE x : x \in edges }
  /\ epoch' = epoch + 1
  /\ UNCHANGED nextId

Next ==
  \/ \E s, d \in Sessions, sc \in SUBSET Scopes, h \in 1..MaxHops : CreateRootEdge(s, d, sc, h)
  \/ \E pid \in 1..nextId, d \in Sessions, sc \in SUBSET Scopes, h \in 1..MaxHops : CreateChildEdge(pid, d, sc, h)
  \/ \E eid \in 1..nextId : RevokeEdge(eid)

\* Safety Invariants
NoSelfLoops == \A e \in ActiveEdges : e.src # e.dst
NoActiveCycles == \A u \in Sessions : ~Reachable(u, u)
AttenuationHolds ==
  \A e \in ActiveEdges :
    e.parent # 0 =>
      \E p \in ActiveEdges :
        /\ p.id = e.parent
        /\ e.scopes \subseteq p.scopes
        /\ e.hops < p.hops
EpochMonotonic == epoch >= 0 /\ epoch >= Cardinality(edges)
NoOrphanActiveChild ==
  \A e \in ActiveEdges :
    e.parent # 0 => \E p \in ActiveEdges : p.id = e.parent

Safety == NoSelfLoops /\ NoActiveCycles /\ AttenuationHolds /\ EpochMonotonic /\ NoOrphanActiveChild
====
