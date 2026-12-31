# OPERATION ALLIANCE — Contract Snapshot Payment-to-Fulfillment Assurance

**Document status:** Draft for discussion. Non-binding scope proposal. No contract, funding, partnership, or production commitment is implied or claimed.

**Proposed engagement:** Offline, synthetic, read-only comparative pilot.

**Production status:** HOLD — no production deployment is proposed in this phase.

**Commercial status:** Subject to written agreement and funding before any implementation work begins.

## 1. Objective

Evaluate whether CoreGuard provides measurable incremental assurance at the boundary between payment confirmation and report generation or release in a Contract Snapshot workflow.

The exercise examines whether a fulfillment action is:

- Based on authentic and authorized payment evidence.
- Supported by the required settlement evidence from a source BeyondGlobal designates.
- Bound to a valid, unrevoked authorization at the point of fulfillment.
- Protected against replay and duplicate fulfillment within the agreed boundary.
- Correctly held or left `UNKNOWN` when the outcome cannot be established.

The objective is not to replace BeyondGlobal's controls, payment providers, settlement infrastructure, or fulfillment system.

## 2. Exact integration boundary

```text
Payment Evidence -> Authorization Decision -> Fulfillment Permit -> Report Generation / Release -> Execution Evidence -> Reconciliation
```

CoreGuard would operate as an assurance and decision-evidence layer around the agreed authorization-to-fulfillment boundary.

CoreGuard would not initiate, process, custody, or settle payments; generate or release customer reports itself; act as the source of truth for settlement; override BeyondGlobal's existing controls; or treat a provider payment confirmation as proof of final settlement.

BeyondGlobal retains authority over its workflow, evidence sources, authorization policy, baseline, and expected outcomes.

## 3. Evidence model kept separate

| Evidence class | Question to establish | Reference status (synthetic) |
| --- | --- | --- |
| Payment confirmation | Did the payment provider report a payment event? | Implemented in reference fixture model |
| Authenticity | Can the evidence origin and integrity be verified? | Implemented with Ed25519 + pinned registry |
| Source authority | Was the signer authorized for this evidence kind? | Implemented with role-bound keys |
| Settlement confirmation | Is there independent evidence of the required settlement state? | Implemented as a separate independent-source check; real settlement source is BeyondGlobal-defined |
| Fulfillment authorization | Was report generation or release permitted? | Implemented, bound to contract/report/amount/currency/payee and validity window |
| Execution evidence | What actually happened at the fulfillment boundary? | Implemented as a signed executor receipt; missing/tampered receipt becomes `UNKNOWN` |
| Reconciliation | Can an uncertain outcome be resolved without assuming success? | Implemented via authorized reconciliation evidence; `INCONCLUSIVE` keeps `UNKNOWN` |

A payment confirmation does not become settlement confirmation. A valid signature does not become authorization. An authorization decision does not become proof of execution.

## 4. Open gaps and honest status

These gaps are not hidden or claimed as solved:

| Gap | What still needs to be established | Status before a funded pilot |
| --- | --- | --- |
| Payment vs settlement | Independent settlement source mapping for BeyondGlobal's workflow | Reference model only; needs BeyondGlobal-defined source/interface |
| Evidence authenticity | Real provider signature verification and key distribution | Reference keys only; needs agreed interface and key lifecycle |
| Authority binding | Mapping BeyondGlobal's roles and policies to signing keys | Needs workflow and policy input |
| Fulfillment idempotency | Boundary guarantees inside BeyondGlobal's report generator/releaser | Needs the real executor interface and race testing |
| Executor side effects | Proving no side effect on refusal/HOLD in the actual integration | Reference harness proves negative side-effect evidence only on the synthetic executor |
| Uncertain outcome | Reconciliation against actual settlement/fulfillment records | Reference reconciliation only; needs designated source |
| Race conditions | Authorization-expiry, revocation, and context-swap races at the real boundary | Synthetic boundary re-check implemented; real integration untested |
| Durable recovery | Crash/restart behavior with production-grade storage | Local file store only; not HA and not distributed consensus |
| Independent baseline | Scenarios and expected outcomes authored and frozen by BeyondGlobal | Not performed; sample file is a placeholder, not BeyondGlobal's baseline |
| Production KMS/HSM | Managed key custody and operational controls | Not built or claimed |
| External security assessment | Independent third-party review | Not performed |
| Exactly-once execution | Guarantee across systems that may lack atomicity/idempotency | Explicitly not claimed; depends on the executor's guarantees |

## 5. Proposed scenario groups

BeyondGlobal authors and controls its own expected outcomes. These are categories, not predetermined verdicts.

- **A. Payment evidence:** valid confirmation; missing or malformed confirmation; conflicting payment references; unauthorized source; invalid signature or altered evidence; confirmation without settlement evidence; stale evidence.
- **B. Authorization:** valid authorization; expired or revoked authorization; authorization for another report or contract; changed amount, recipient, or fulfillment context; authorization valid at issue time but invalid at execution time.
- **C. Fulfillment integrity:** first authorized fulfillment; repeated request with the same idempotency key; replay with a different key for the same operation; fulfillment after revocation; report request with incomplete evidence; changed context before execution.
- **D. Uncertain outcomes and recovery:** payment provider timeout; executor timeout after submission; process restart after a decision or uncertain attempt; duplicate or delayed callback; missing or invalid execution receipt; reconciliation that confirms, rejects, or cannot establish the outcome.
- **E. Adversarial scenarios:** independently authored BeyondGlobal cases; boundary races; conflicting evidence sources; replay after recovery or state restoration; evidence substitution between two contracts or reports.

The final corpus and expected outcomes are frozen with pinned revisions and input digests before the comparative run.

## 6. Inputs requested from BeyondGlobal

Synthetic or sanitized materials only:

1. A concise description of the Contract Snapshot workflow.
2. Existing payment-confirmation and fulfillment state transitions.
3. Current control and authorization boundary.
4. Evidence fields available at each transition, with synthetic example payloads.
5. Intended idempotency and retry behavior.
6. Definition of payment confirmation versus settlement confirmation in this workflow, and the designated settlement source.
7. Independently authored scenarios and expected outcomes.
8. Acceptance thresholds and operational constraints.

No production credentials, customer records, private keys, live payment data, or deployed system access are required for the offline phase.

## 7. Proposed deliverables

1. **Workflow Boundary Specification** — actors, states, evidence sources, trust boundaries, responsibility matrix.
2. **Frozen Baseline Package** — BeyondGlobal-authored baseline configuration, expected outcomes, revision identifiers, input digests.
3. **Adversarial Scenario Corpus** — jointly reviewed, with BeyondGlobal retaining authorship of its independent cases.
4. **CoreGuard Reference Adapter** — only the interface explicitly included in the funded scope.
5. **Reproducible Execution Package** — per-case expected and observed results, logs, hashes, pinned revisions, and signed decision receipts.
6. **Comparative Assurance Report** — incremental detection, overlap, false acceptance, false rejection, latency, operational overhead, unresolved limitations.
7. **Independent Verification Instructions** — steps for BeyondGlobal to reproduce and verify the package offline.
8. **Go/No-Go Recommendation** — whether evidence supports a subsequent customer-funded or sponsored pilot.

## 8. Measurement and acceptance

Thresholds are agreed before running the test. Measurements cover:

- Correct handling of valid positive-control cases.
- Detection of unauthorized, expired, replayed, or context-mismatched requests.
- Handling of missing, conflicting, or unverifiable evidence.
- Duplicate fulfillment prevention within the tested boundary.
- Preservation of `UNKNOWN` when execution cannot be established.
- Incremental failure classes detected beyond the existing baseline.
- False acceptance and false rejection within the frozen corpus.
- Verification latency and evidence-reconciliation effort.
- Integration complexity, maintenance burden, operational dependencies.

An outcome is reported as observed only when supported by run artifacts. Untested scenarios remain `NOT_EVALUATED`. An expected outcome is never substituted for an observed outcome.

## 9. Proposed delivery schedule (planning estimate)

| Phase | Estimated effort | Output |
| --- | --- | --- |
| Scope and boundary agreement | 2-3 working days | Signed-off scope and responsibility matrix |
| Baseline and scenario freeze | 2-3 working days | Pinned inputs and acceptance matrix |
| Adapter and comparative harness | 5-8 working days | Agreed offline integration |
| Execution and independent verification | 2-3 working days | Reproducible evidence package |
| Final review | 1-2 working days | Comparative report and recommendation |

Indicative total: 12-19 working days, depending on interface completeness and the number of independently authored cases. This is a planning estimate, not a delivery commitment. Additional implementation requires a written change in scope.

## 10. Proposed commercial structure

A staged, funded approach is preferred.

- **Stage A — Paid qualification and technical scoping.** Estimated 8-12 engineering hours. Proposed planning range USD 750-1,250. Output: finalized interface, responsibility matrix, test plan, acceptance criteria, delivery estimate.
- **Stage B — Comparative pilot.** Estimated 48-72 CoreGuard engineering hours. Initial planning range USD 4,500-7,500 for the defined CoreGuard scope. Final fee agreed after Stage A.

BeyondGlobal's independent assessment and review costs are separate. Third-party infrastructure, external assessment, or additional engineering is separately agreed.

Possible funding routes: BeyondGlobal-sponsored engagement; customer-funded pilot; third-party-sponsored demonstration; mutually agreed co-funded engagement. No implementation begins before funding, milestones, responsibilities, and payment terms are agreed in writing.

## 11. IP, confidentiality, and responsibilities

- Each party retains its pre-existing intellectual property.
- New adapters, integration code, and jointly created materials are governed by a separate written agreement.
- BeyondGlobal retains authority over its baseline and independent expected outcomes.
- CoreGuard retains ownership of its pre-existing platform and generic reusable components.
- Neither party receives exclusivity by default.
- Neither party may use the other's name, confidential material, or findings in public promotion without written approval.
- The customer retains responsibility for its payment infrastructure, settlement sources, and production fulfillment controls.

## 12. Explicit exclusions and limitations

This initial exercise does not establish production readiness or certification; real-world payment settlement or financial safety; distributed high availability; managed KMS/HSM operation; external penetration-test assurance; or exactly-once execution across systems lacking the necessary atomicity or idempotency guarantees. If an execution outcome cannot be independently established, the evidence remains unresolved rather than being represented as successful.

## 13. Decision gate

Proceed to a customer-facing or production-oriented pilot only if:

1. BeyondGlobal independently authors and freezes its baseline and expected outcomes.
2. The agreed test package is reproducible.
3. Incremental assurance is demonstrated on the agreed workflow.
4. No unresolved critical finding remains within the agreed scope.
5. Integration effort and operational burden are commercially acceptable.
6. A named sponsor or customer agrees to fund the next stage.

The intended outcome is a measurable business decision, not a predetermined endorsement of CoreGuard.

## 14. Current public reference artifacts

CoreGuard has published a synthetic reference for this boundary: `examples/contract-snapshot-assurance/` (`assurance.mjs`, `run.mjs`, `verify.mjs`, and README). It is reference evidence only. It is not BeyondGlobal's baseline, not a live integration, and not independently validated by BeyondGlobal. Its boundaries and limits are documented in the example README and in `docs/payment-assurance/ALLIANCE-002-REFERENCE-GAPS.md`.
