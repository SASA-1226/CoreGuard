# CG Temporal Evidence (CG-TEMPORAL/1) — Temporal Authorization Assurance

Status: **reference/in-process implementation, offline and synthetic.** This is
not a production timestamp authority, not an independent audit, and not an
approval or partnership. It closes the temporal gaps identified in the
CG-HOLD review with code, tests and honest boundaries.

## Governing rule

**UNKNOWN TIME -> NO RELEASE.**

Every `releaseHold` decision now carries time as part of the authorization
evidence. A release is refused when the clock is invalid, throws, contradicts
another observed time, jumps outside the configured policy, or cannot be
separated from the signer's claim.

## Release evidence record (`CG-TEMPORAL/1`)

`releaseHold` produces a `HOLD_RELEASE_DECISION` record and persists it with
the hold state in one atomic file replace. The record contains:

1. **Signer-claimed time** — `time.signerClaimedIssuedAt` (approval
   `issuedAt`). It is a provenance bound, not permission to extend a window.
2. **Locally observed receipt time** — `time.locallyObservedReceiptAt.value`
   with `source` and `accuracyMs`. When the caller does not pass `receivedAt`,
   the single evaluation reading is reused and labelled as entry time.
3. **Authorization evaluation time** — `time.authorizationEvaluationTime`,
   the exact single clock reading used for every check and persisted as
   `recordedAt`. The code never takes a second reading during save.
4. **Independent time witness** — `time.independentTimeWitness`, optional or
   required by policy. It carries its own `source`, `observedAt` and
   `proofDigest`; it must differ from the local clock source and agree with the
   evaluation time inside `witnessToleranceMs`.
5. **Persistence evidence** — `previousStateVersion`, `stateVersion`
   (`previous + 1`) and `recordDigest` (SHA-256 over canonical record JSON),
   saved together with the hold. `verifyRecordDigest` runs on load; a tampered
   store fails closed with `HOLD_STORE_INTEGRITY_FAILED`.

The record also binds the hold id, action, decision, signer actor/key/role,
approval digest and the effective temporal policy.

## Policy and options

`createHoldLifecycle({ temporalPolicy })` accepts:

| Option | Default | Meaning |
|---|---|---|
| `releaseGracePeriodMs` | `0` | Explicit post-expiry grace window. `0` means **no release at or after hold expiry**. |
| `requireTimeWitness` | `false` | Require an independent witness for release. |
| `witnessToleranceMs` | `300000` | Maximum allowed difference between witness and evaluation time. |
| `clockSource` | `"INJECTED_CLOCK"` | Source label recorded with the evaluation time. |
| `clockAccuracyMs` | `0` | Clock accuracy metadata recorded in the evidence. |
| `rejectClockRollback` | `true` | Reject a clock reading earlier than the previous local reading. |
| `maxForwardJumpMs` | `null` | Optional maximum forward jump between local readings. |
| `clockSkewMs` | `60000` | Future tolerance for the signer's `issuedAt`. |

With `releaseGracePeriodMs > 0`, a release is allowed after hold expiry only
if: evaluation and receipt are both inside the grace window, and the signer's
`issuedAt` is strictly before `hold.expiresAt`. Otherwise it fails with
`HOLD_EXPIRED`, `APPROVAL_RECEIVED_AFTER_EXPIRY` or
`APPROVAL_ISSUED_AFTER_HOLD_EXPIRY`.

## Fail-closed codes

- Clock/time input: `CLOCK_UNAVAILABLE` (clock threw), `CLOCK_INVALID`
  (null, undefined, NaN, Invalid Date, empty/non-ISO string, non-finite),
  `CLOCK_ROLLBACK`, `CLOCK_FORWARD_JUMP`, `CLOCK_CONTRADICTION` (receipt
  after evaluation), `RECEIPT_TIME_INVALID`, `CLOCK_POLICY_INVALID`.
- Witness: `TIME_WITNESS_REQUIRED`, `TIME_WITNESS_INVALID`,
  `TIME_WITNESS_CONFLICT`.
- Window: `HOLD_EXPIRED`, `APPROVAL_RECEIVED_AFTER_EXPIRY`,
  `APPROVAL_ISSUED_AFTER_HOLD_EXPIRY`, `APPROVAL_EXPIRED`, `INVALID_APPROVAL`.
- State/persistence: `STATE_VERSION_CONFLICT`,
  `STATE_CHANGED_DURING_EVALUATION`, `HOLD_ALREADY_CLOSED`,
  `HOLD_STORE_WRITE_FAILED`, `HOLD_STORE_INTEGRITY_FAILED`.
- External verification: `DECISION_RECORD_INVALID`,
  `DECISION_RECORD_TAMPERED`, `APPROVAL_DIGEST_MISMATCH`,
  `UNTRUSTED_SIGNER_KEY`, `INVALID_APPROVAL_SIGNATURE`,
  `STATE_RECORD_MISMATCH`.

## Direct release and escalation paths

- **Direct `releaseHold`** takes one clock reading and independently enforces
  hold expiry, receipt delay, approval expiry, state/version and the grace
  policy. It no longer relies on the escalation path having run.
- **Policy-bound evaluation (`evaluateHoldDecisions`)** accepts a strict ISO
  string or a clock function called once; invalid/exceptional time returns
  `INVALID_NOW` with `releaseAuthorized: false`. It records `evaluatedAt` and
  `timeEvidence`, validates the optional witness, and keeps the existing
  recording-time escalation deadline, quorum, duplicate-actor and
  modified-action checks.
- **`resolveHoldIntegration`** in agent-gate passes through `evaluationTime`,
  `receivedAt`, `timeWitness`, `expectedStateVersion` and `clockSource`.

## Persistence and restart

- `persist()` writes to a temporary file, fsyncs it, then renames it over the
  store. `releaseHold` checks the on-disk `stateVersion` and `state` before
  replacing the store; a stale instance fails with `STATE_VERSION_CONFLICT`
  and restores its in-memory hold.
- On load, every persisted decision record digest is verified. A tampered
  store throws `HOLD_STORE_INTEGRITY_FAILED`.
- Restart never revalidates or extends an old approval into a new release: an
  unreleased hold is still subject to the current clock and policy, and a
  released hold keeps its prior `RELEASED`/`ALLOW` state and refuses replay.

## External verification

`verifyTemporalDecisionRecord({ record, trustedPublicKeys })` is exported from
`packages/hold-lifecycle/temporal-assurance.mjs` (and re-exported by
`packages/hold-lifecycle/index.mjs`). A third party can verify the record
using Ed25519 public keys held outside the record/package. It checks the
record digest, approval digest, signer signature, state version and every
temporal invariant. It does not read a local clock. `lifecycle.verifyHoldEvidence`
uses the same verifier and also checks that the record's state/version match
the hold.

## Execution enforcement boundary (CG-EXEC/1)

Temporal validity inside the lifecycle is necessary but not sufficient: an
allow decision must also be enforced where the downstream action would happen.
`packages/hold-lifecycle/execution-boundary.mjs` (`createExecutionBoundary`)
provides the reference enforcement point and is re-exported from
`packages/hold-lifecycle/index.mjs`.

- **Refusal before execution:** `HOLD`, `DENY`, invalid/refused release
authorization, invalid or pending escalation quorum, action-hash mismatch,
wrong hold state/version, missing/invalid clock and store-write failure all
return `HELD`/`DENIED` with `executorCalls: 0`. Tests assert the executor mock
was never invoked, the ledger balance and entry count did not change, and the
partial-write counter stayed at zero.
- **Separate direct and escalation paths:** `DIRECT_RELEASE` validates a
`releaseHold` result; `ESCALATION_QUORUM` validates `evaluateHoldDecisions`
plus the verified frozen policy snapshot and its quorum/over-objection events.
The escalation test uses its own executor and does not rely on a direct
lifecycle release.
- **Final boundary check:** the boundary reads the clock and current context
before and immediately before invoking the executor. A context/state-version
change returns `CONTEXT_CHANGED_BEFORE_EXECUTION`; expiry crossing at the final
reading returns `AUTHORIZATION_EXPIRED_AT_BOUNDARY`. No executor is called.
- **Replay protection (cross-process):** an `IN_PROGRESS` record keyed by
`authorizationDigest` is persisted (atomic temp file + fsync + rename + file
mode `0600`) before the executor call. Before that write, the boundary takes a
per-authorization claim file `${storePath}.claims/<digest>.claim` with
`open(..., "wx")` (`O_CREAT|O_EXCL`), which the OS makes atomic across
processes on one shared local filesystem. Replaying the same authorization in
the same boundary, against a second executor sharing the store, in another OS
process that loaded the store before the first write, or after restart returns
`AUTHORIZATION_REPLAYED` / `EXECUTION_IN_PROGRESS` with zero calls to the
second executor. A pre-execution refusal releases the claim; an executed or
`UNKNOWN` attempt keeps it, so even an emptied JSON store cannot reopen the
authorization. A concurrency test starts four separate Node processes on one
shared store and asserts exactly one execution.
- **UNKNOWN, never silent success:** timeout, executor exception, missing
`enforcementReceipt`, or a receipt with a mismatched status/digest/action hash
returns `UNKNOWN` with `reconciliationRequired: true`. The receipt must also
carry an Ed25519 `signature` over
`enforcementReceiptSigningPayload(receipt)` made by a key in the verifier's
external `trustedEnforcementKeys` map; missing, unsigned, forged, tampered,
wrong-role, or untrusted-key receipts return `ENFORCEMENT_RECEIPT_UNVERIFIED`.
A late executor reply is ignored. Only `reconcile()` with explicit external
evidence (`APPLIED` or `NOT_APPLIED`, matching digest, non-empty source) signed
over `reconciliationEvidenceSigningPayload(evidence)` by a key in the
external `trustedReconciliationKeys` map resolves the record; forged,
unsigned, tampered or untrusted evidence returns
`RECONCILIATION_EVIDENCE_UNVERIFIED` and the record stays `UNKNOWN`.
Signing payloads use domain-separated canonical JSON (`CGEXEC/1:...`), and the
receipt and reconciliation key maps are separate roles.
- **Tests:** `test/integrations/hold-execution-boundary.test.mjs` (13 tests).
Focused run: `node --test test/integrations/hold-execution-boundary.test.mjs`.

## Test coverage

`test/integrations/hold-temporal-assurance.test.mjs` covers: five-part
evidence and external verification after restart; invalid clock values and
clock exceptions; rollback and forward jump; hold/approval expiry boundaries,
late receipt and explicit grace policy; witness required/valid/invalid/
conflict; contradictory receipt; persistence failure restore; state-version
conflict across instances; restart safety and tampered store; HOLD states and
invalid status/escalation time; external verifier tamper/key/policy attacks;
policy-authority invalid time, witness checks, quorum/duplicate/expired/
restart determinism/policy expiry; and agent-gate release integration.
`test/integrations/hold-execution-boundary.test.mjs` additionally covers the
negative side-effect evidence, direct/escalation separation, context mutation,
expiry crossing, replay across a second executor/restart, `UNKNOWN`/
reconciliation and store-write failure at the execution boundary.

Run the focused suite with:

```text
node --test test/integrations/hold-temporal-assurance.test.mjs
```

## Honest boundaries (not built or claimed)

- No live external timestamp authority, RFC 3161/TSA integration or
  distributed clock ordering. An independent witness is checked for source
  separation, digest shape and consistency; its truthfulness is not proven.
- The single clock reading is trusted as configured by the caller. Clock
  monotonicity is tracked inside one lifecycle instance; cross-process clock
  ordering is not solved.
- JSON file persistence with atomic rename and version checks is a reference.
  It is not a distributed database, HA store, WORM ledger or multi-node
  consensus protocol.
- External key roots and trusted constants remain the verifier's
  responsibility; KMS/HSM custody and live payment/execution integrations are
  reference-only or not connected.
- The execution boundary proves that it did not invoke   the executor before its
  checks passed; it cannot prove what an external executor does after being
  called. Timeout/exception/missing-receipt outcomes stay `UNKNOWN`.
- **Distributed lock limits:** the claim lock is an `O_CREAT|O_EXCL` file on a
  local filesystem shared by the participating processes. It prevents reuse on
  one host or a shared volume that honours `O_EXCL` atomically (local disk,
  NFSv3+ with exclusive create). It is not a distributed consensus protocol: a
  volume that does not enforce `O_EXCL` atomically (some object stores, FUSE
  mounts, misconfigured NFS) or a process that deletes the claim file can
  break it; claim files are not garbage-collected; the JSON record store is
  still a single shared file whose writes for different authorization digests
  can race (the claim protects the same authorization from running twice, not
  the whole store from lost updates); there is no lease expiry, fencing token
  or HA quorum, and a crash between claim creation and the executor call
  leaves `IN_PROGRESS` that needs operator reconciliation. Production use
  needs a real transactional store or consensus-backed lock (for example a
  database unique constraint or CAS on the authorization digest).
  Reconciliation evidence and enforcement receipts are verified against
  external Ed25519 public keys supplied by the verifier; the truthfulness of
  the signer and the external state it reports are not proven, and there is no
  live bank/ledger/executor integration. The file-backed replay store plus
  O_EXCL claim files block same-authorization replay across local processes,
  but are not a distributed consensus lock or HA database (see the lock limits
  above).
- `receivedAt` supplied by a caller is stored as caller-asserted receipt time,
  not as independent proof that the system first possessed the approval then.
- No third-party security audit, commercial validation, production adoption,
  payment, approval or partnership is claimed by this work.
