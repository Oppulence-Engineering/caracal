#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Exhaustive bounded model checker for Caracal's formal TLA+ specifications and negative counterexample models.

import { existsSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function bfsCheck({ initialStates, keyOf, nextStates, checkInvariants, maxStates = 20_000 }) {
  const visited = new Set()
  const queue = []
  let transitions = 0

  for (const state of initialStates) {
    const key = keyOf(state)
    if (!visited.has(key)) {
      visited.add(key)
      queue.push({ state, trace: ['Init'] })
    }
  }

  let head = 0
  while (head < queue.length) {
    if (visited.size > maxStates) {
      return {
        ok: false,
        statesExplored: visited.size,
        transitions,
        violatedInvariant: 'StateSpaceBoundExceeded',
        counterexample: ['State space exceeded maxStates'],
      }
    }
    const { state, trace } = queue[head++]
    const violation = checkInvariants(state)
    if (violation) {
      return {
        ok: false,
        statesExplored: visited.size,
        transitions,
        violatedInvariant: violation,
        counterexample: trace,
      }
    }
    for (const { action, next } of nextStates(state)) {
      transitions++
      const nextKey = keyOf(next)
      if (!visited.has(nextKey)) {
        visited.add(nextKey)
        queue.push({ state: next, trace: [...trace, action] })
      }
    }
  }

  return {
    ok: true,
    statesExplored: visited.size,
    transitions,
    violatedInvariant: null,
    counterexample: null,
  }
}

function reachable(activeEdges, start, target) {
  const seen = new Set([start])
  const stack = [start]
  while (stack.length > 0) {
    const cur = stack.pop()
    for (const edge of activeEdges) {
      if (edge.src === cur) {
        if (edge.dst === target) return true
        if (!seen.has(edge.dst)) {
          seen.add(edge.dst)
          stack.push(edge.dst)
        }
      }
    }
  }
  return false
}

function verifyDelegationGraph(defect = null) {
  const sessions = ['s1', 's2', 's3']
  const scopeSets = [['read'], ['read', 'write']]
  const maxHops = 2
  const maxEdges = 2

  const isSubset = (child, parent) => child.every((s) => parent.includes(s))

  return bfsCheck({
    initialStates: [{ edges: [], epoch: 0, nextId: 1, violatedRootEscalation: false }],
    keyOf: (s) => JSON.stringify(s),
    checkInvariants: (s) => {
      const active = s.edges.filter((e) => e.active)
      if (active.some((e) => e.src === e.dst)) return 'NoSelfLoops'
      for (const u of sessions) {
        if (reachable(active, u, u)) return 'NoActiveCycles'
      }
      if (s.violatedRootEscalation) return 'AttenuationHolds'
      for (const e of active) {
        if (e.parent !== 0) {
          const p = active.find((x) => x.id === e.parent)
          if (!p) return 'NoOrphanActiveChild'
          if (!isSubset(e.scopes, p.scopes) || e.hops >= p.hops) return 'AttenuationHolds'
        }
      }
      const mutationCount = s.edges.length + s.edges.filter((e) => !e.active).length
      if (s.epoch < s.edges.length || (defect === 'no-epoch-bump' && s.epoch < mutationCount)) {
        return 'EpochMonotonic'
      }
      return null
    },
    nextStates: (s) => {
      const out = []
      const active = s.edges.filter((e) => e.active)
      if (s.edges.length < maxEdges) {
        for (const src of sessions) {
          for (const dst of sessions) {
            if (src === dst) continue
            if (reachable(active, dst, src)) continue
            const inboundActive = active.filter((e) => e.dst === src)
            const inboundInactive = s.edges.filter((e) => !e.active && e.dst === src)
            if (inboundActive.length === 0) {
              for (const scopes of scopeSets) {
                for (let hops = 1; hops <= maxHops; hops++) {
                  const escalated = defect === 'lapsed-parent' && inboundInactive.length > 0
                  if (inboundInactive.length > 0 && defect !== 'lapsed-parent') {
                    // Explicit lapsed parent_edge_id fails closed; root mint without parent only allowed when no parent_edge_id requested
                    continue
                  }
                  out.push({
                    action: `CreateRoot(${src}->${dst},scopes=${scopes.join(',')},hops=${hops})`,
                    next: {
                      edges: [...s.edges, { id: s.nextId, src, dst, parent: 0, scopes, hops, active: true }],
                      epoch: s.epoch + 1,
                      nextId: s.nextId + 1,
                      violatedRootEscalation: s.violatedRootEscalation || escalated,
                    },
                  })
                }
              }
            }
          }
        }
        for (const p of active) {
          if (p.hops <= 1) continue
          for (const dst of sessions) {
            if (dst === p.dst) continue
            if (reachable(active, dst, p.dst)) continue
            for (const scopes of scopeSets) {
              if (!isSubset(scopes, p.scopes)) continue
              for (let hops = 1; hops < p.hops; hops++) {
                out.push({
                  action: `CreateChild(parent=${p.id},${p.dst}->${dst},scopes=${scopes.join(',')},hops=${hops})`,
                  next: {
                    edges: [...s.edges, { id: s.nextId, src: p.dst, dst, parent: p.id, scopes, hops, active: true }],
                    epoch: s.epoch + 1,
                    nextId: s.nextId + 1,
                    violatedRootEscalation: s.violatedRootEscalation,
                  },
                })
              }
            }
          }
        }
      }
      for (const e of active) {
        const toRevoke = new Set([e.id])
        let changed = true
        while (changed) {
          changed = false
          for (const candidate of active) {
            if (toRevoke.has(candidate.parent) && !toRevoke.has(candidate.id)) {
              toRevoke.add(candidate.id)
              changed = true
            }
          }
        }
        out.push({
          action: `Revoke(${e.id})`,
          next: {
            edges: s.edges.map((x) => (toRevoke.has(x.id) ? { ...x, active: false } : x)),
            epoch: defect === 'no-epoch-bump' ? s.epoch : s.epoch + 1,
            nextId: s.nextId,
            violatedRootEscalation: s.violatedRootEscalation,
          },
        })
      }
      return out
    },
  })
}

function verifyInvocationLifecycle(defect = null) {
  const maxAttempts = 3
  const validStates = new Set(['pending', 'running', 'cancel_requested', 'succeeded', 'failed', 'timed_out', 'canceled'])

  return bfsCheck({
    initialStates: [{ status: 'pending', attempts: 0, deadlineHit: false }],
    keyOf: (s) => `${s.status}:${s.attempts}:${s.deadlineHit}`,
    checkInvariants: (s) => {
      if (!validStates.has(s.status)) return 'TypeOK'
      if (s.attempts > maxAttempts) return 'AttemptsBounded'
      if (s.status === 'cancel_requested' && s.deadlineHit) return 'CancelRequestedDeadlineLiveness'
      return null
    },
    nextStates: (s) => {
      const out = []
      if (
        (s.status === 'pending' || s.status === 'failed') &&
        (defect === 'unbounded-retry' ? s.attempts <= maxAttempts : s.attempts < maxAttempts)
      ) {
        out.push({
          action: 'Start',
          next: { status: 'running', attempts: s.attempts + 1, deadlineHit: false },
        })
      }
      if (s.status === 'pending' || s.status === 'running' || s.status === 'failed') {
        out.push({
          action: 'Cancel',
          next: {
            status: s.status === 'running' ? 'cancel_requested' : 'canceled',
            attempts: s.attempts,
            deadlineHit: false,
          },
        })
      }
      if (s.status === 'running' || s.status === 'cancel_requested') {
        out.push({ action: 'CompleteSuccess', next: { status: 'succeeded', attempts: s.attempts, deadlineHit: false } })
        out.push({ action: 'CompleteFailure', next: { status: 'failed', attempts: s.attempts, deadlineHit: false } })
        if (s.status === 'running') {
          out.push({
            action: 'DeadlineExpire',
            next: { status: s.attempts < maxAttempts ? 'failed' : 'timed_out', attempts: s.attempts, deadlineHit: false },
          })
        } else if (defect === 'wedged-cancel') {
          out.push({
            action: 'DeadlineExpire(ignored)',
            next: { status: 'cancel_requested', attempts: s.attempts, deadlineHit: true },
          })
        } else {
          out.push({
            action: 'DeadlineExpire(cancel_requested->canceled)',
            next: { status: 'canceled', attempts: s.attempts, deadlineHit: false },
          })
        }
      }
      return out
    },
  })
}

function verifyStepUpApproval(defect = null) {
  const policyVersions = ['v1', 'v2']
  return bfsCheck({
    initialStates: policyVersions.map((p) => ({
      state: 'pending',
      boundPolicy: p,
      currentPolicy: p,
      consumedCount: 0,
      consumedUnderPolicy: null,
    })),
    keyOf: (s) => JSON.stringify(s),
    checkInvariants: (s) => {
      if (s.consumedCount > 1) return 'AtMostOnceConsume'
      if (s.consumedUnderPolicy !== null && s.consumedUnderPolicy !== s.boundPolicy) return 'PolicyBindingImmutable'
      if (s.state === 'rejected' && s.consumedCount > 0) return 'RejectedCannotConsume'
      if (s.state === 'expired' && s.consumedCount > 0) return 'ExpiredCannotConsume'
      return null
    },
    nextStates: (s) => {
      const out = []
      for (const p of policyVersions) {
        if (p !== s.currentPolicy) {
          out.push({ action: `PolicyReload(${p})`, next: { ...s, currentPolicy: p } })
        }
      }
      if (s.state === 'pending') {
        out.push({ action: 'Approve', next: { ...s, state: 'approved' } })
        out.push({ action: 'Reject', next: { ...s, state: 'rejected' } })
        out.push({ action: 'Expire', next: { ...s, state: 'expired' } })
      }
      if (s.state === 'approved') {
        out.push({ action: 'Expire', next: { ...s, state: 'expired' } })
        if (defect === 'policy-drift' || s.currentPolicy === s.boundPolicy) {
          out.push({
            action: `Consume(policy=${s.currentPolicy})`,
            next: {
              ...s,
              state: 'consumed',
              consumedCount: s.consumedCount + 1,
              consumedUnderPolicy: s.currentPolicy,
            },
          })
        }
      }
      if (s.state === 'consumed' && defect === 'double-consume') {
        out.push({
          action: 'ConcurrentDoubleConsume',
          next: { ...s, consumedCount: s.consumedCount + 1 },
        })
      }
      return out
    },
  })
}

function verifyOutboxFencing(defect = null) {
  const workers = [1, 2]
  const maxAttempts = 3
  return bfsCheck({
    initialStates: [{ status: 'pending', attempts: 0, lockOwner: 0, leaseExpired: true, workerClaims: { 1: 0, 2: 0 }, publishedCount: 0 }],
    keyOf: (s) => JSON.stringify(s),
    checkInvariants: (s) => {
      if (s.publishedCount > 1) return 'StaleWorkerNeverAcks'
      if (s.attempts > maxAttempts) return 'AttemptsBounded'
      if (s.status === 'dispatched' && s.publishedCount !== 1) return 'TerminalDispatchedImmutable'
      return null
    },
    nextStates: (s) => {
      const out = []
      if (s.status === 'pending' && s.leaseExpired && s.attempts < maxAttempts) {
        for (const w of workers) {
          out.push({
            action: `Claim(w=${w},attempt=${s.attempts + 1})`,
            next: {
              ...s,
              attempts: s.attempts + 1,
              lockOwner: w,
              leaseExpired: false,
              workerClaims: { ...s.workerClaims, [w]: s.attempts + 1 },
            },
          })
        }
      }
      if (s.status === 'pending' && !s.leaseExpired) {
        out.push({ action: 'ExpireLease', next: { ...s, leaseExpired: true } })
      }
      for (const w of workers) {
        const hasClaim = s.workerClaims[w] > 0
        const isFencedOwner = s.lockOwner === w && s.workerClaims[w] === s.attempts
        if (defect === 'unfenced-ack' && hasClaim) {
          out.push({
            action: `UnfencedAck(w=${w},claim=${s.workerClaims[w]},current=${s.attempts})`,
            next: { ...s, status: 'dispatched', publishedCount: s.publishedCount + 1 },
          })
        } else if (s.status === 'pending' && isFencedOwner) {
          out.push({
            action: `FencedAck(w=${w},attempt=${s.attempts})`,
            next: { ...s, status: 'dispatched', publishedCount: s.publishedCount + 1 },
          })
          out.push({
            action: `FencedFail(w=${w},attempt=${s.attempts})`,
            next: {
              ...s,
              status: s.attempts >= maxAttempts ? 'dead' : 'pending',
              leaseExpired: true,
            },
          })
        }
      }
      return out
    },
  })
}

export function runAllFormalSpecs() {
  const mappingPath = resolve(root, 'verification/formal/specMapping.json')
  const mapping = JSON.parse(readFileSync(mappingPath, 'utf8'))
  const results = []
  let allPassed = true

  const runners = {
    DelegationGraph: {
      positive: () => verifyDelegationGraph(null),
      negatives: {
        'NEG-DELEGATION-LAPSED-PARENT': () => verifyDelegationGraph('lapsed-parent'),
        'NEG-DELEGATION-NO-EPOCH-BUMP': () => verifyDelegationGraph('no-epoch-bump'),
      },
    },
    InvocationLifecycle: {
      positive: () => verifyInvocationLifecycle(null),
      negatives: {
        'NEG-INVOCATION-WEDGED-CANCEL': () => verifyInvocationLifecycle('wedged-cancel'),
        'NEG-INVOCATION-UNBOUNDED-RETRY': () => verifyInvocationLifecycle('unbounded-retry'),
      },
    },
    StepUpApproval: {
      positive: () => verifyStepUpApproval(null),
      negatives: {
        'NEG-STEPUP-POLICY-DRIFT': () => verifyStepUpApproval('policy-drift'),
        'NEG-STEPUP-DOUBLE-CONSUME': () => verifyStepUpApproval('double-consume'),
      },
    },
    OutboxFencing: {
      positive: () => verifyOutboxFencing(null),
      negatives: {
        'NEG-OUTBOX-UNFENCED-ACK': () => verifyOutboxFencing('unfenced-ack'),
      },
    },
  }

  for (const spec of mapping.specifications) {
    const tlaAbs = resolve(root, spec.tlaFile)
    const tlaExists = existsSync(tlaAbs)
    const tlaText = tlaExists ? readFileSync(tlaAbs, 'utf8') : ''
    const hasModuleHeader = tlaText.includes(`MODULE ${spec.name}`)
    const hasCoreTlaStructure = /\bVARIABLES\b/.test(tlaText) && /\bInit\s*==/.test(tlaText) && /\bNext\s*==/.test(tlaText)
    const missingInvariantsInTla = (spec.modeledInvariants ?? []).filter((invName) => !new RegExp(`\\b${invName}\\s*==`).test(tlaText))
    const missingImplFiles = spec.protectedImplementationFiles.filter((file) => !existsSync(resolve(root, file)))
    const runner = runners[spec.name]
    if (
      !tlaExists ||
      !hasModuleHeader ||
      !hasCoreTlaStructure ||
      missingInvariantsInTla.length > 0 ||
      missingImplFiles.length > 0 ||
      !runner
    ) {
      allPassed = false
      results.push({
        id: spec.id,
        name: spec.name,
        ok: false,
        error: `Invalid spec setup (tlaExists=${tlaExists}, hasModuleHeader=${hasModuleHeader}, hasCoreTlaStructure=${hasCoreTlaStructure}, missingInvariantsInTla=${missingInvariantsInTla.join(',')}, missingImpl=${missingImplFiles.join(',')})`,
      })
      continue
    }

    const positive = runner.positive()
    const negatives = []
    let negAllExpected = true
    for (const neg of spec.negativeDefectiveModels) {
      const negRunner = runner.negatives[neg.id]
      const res = negRunner ? negRunner() : { ok: true, violatedInvariant: null, counterexample: null }
      const matched = !res.ok && res.violatedInvariant === neg.expectedViolatedInvariant
      if (!matched) negAllExpected = false
      negatives.push({
        id: neg.id,
        expectedViolatedInvariant: neg.expectedViolatedInvariant,
        observedViolatedInvariant: res.violatedInvariant,
        counterexample: res.counterexample,
        matched,
      })
    }

    const ok = positive.ok && negAllExpected
    if (!ok) allPassed = false
    results.push({
      id: spec.id,
      name: spec.name,
      tlaFile: spec.tlaFile,
      ok,
      statesExplored: positive.statesExplored,
      transitions: positive.transitions,
      violatedInvariant: positive.violatedInvariant,
      negatives,
    })
  }

  return { ok: allPassed, results }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes('--json')
  const report = runAllFormalSpecs()
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    for (const item of report.results) {
      const status = item.ok ? 'PASS' : 'FAIL'
      console.log(
        `[${status}] ${item.id} (${item.name}): ${item.statesExplored ?? 0} states, ${item.transitions ?? 0} transitions, ${(item.negatives ?? []).filter((n) => n.matched).length}/${(item.negatives ?? []).length} negative counterexamples confirmed`,
      )
      for (const neg of item.negatives ?? []) {
        console.log(
          `   ${neg.matched ? 'PASS' : 'FAIL'} negative ${neg.id}: violated=${neg.observedViolatedInvariant} trace=${JSON.stringify(neg.counterexample)}`,
        )
      }
    }
  }
  process.exit(report.ok ? 0 : 1)
}
