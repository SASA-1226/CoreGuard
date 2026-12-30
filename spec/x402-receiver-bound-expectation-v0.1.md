# x402 receiver-bound expectation profile v0.1

**Status:** `DRAFT_FOR_REVIEW` · **Date:** 2026-12-29
**Spec id:** `CG-X402-RE/1` · **Issue:** x402 #4774
**Implementation:** [`packages/x402/receiver-expectation.mjs`](../packages/x402/receiver-expectation.mjs)
**Companion profile:** [`x402-delivery-recovery-v0.1.md`](x402-delivery-recovery-v0.1.md)
**Offline fixture packet:** [`examples/x402-receiver-bound-expectation/`](../examples/x402-receiver-bound-expectation/)

> **Boundary in one sentence.** This profile grades one question only: did the
> receiver compare the delivered bytes and the producer against expectations
> it held before settlement, and did an exact match occur?

It does not grade settlement, whether delivery happened, agreement compliance
or semantic correctness. It runs offline and moves no money.

## 1. The fifth property

The #4774 thread separates four properties: settlement, delivery integrity,
agreement compliance and semantic correctness. A fifth property stays distinct
from all four:

**Receiver-bound expectation match.** The receiver holds the expected artifact
digest and the authorized producer before settlement. The delivered bytes and
receipt are checked against those receiver-held values, not against values the
responder supplies or recomputes at check time.

A self-consistent artifact is still not an authorized artifact. If a recovery
response returns substituted bytes, recomputes the declared digest, and signs a
new receipt consistently, every responder-side check passes. Only the
receiver-held expectation refuses it.

Missing and check-time-fetched expectations fail closed:

| Refusal / boundary code | Trigger |
|---|---|
| `EXPECTED_DIGEST_MISSING` | a required expected artifact digest was not pinned by the receiver |
| `EXPECTED_DIGEST_MISMATCH` | delivered bytes do not hash to the receiver-held expected digest |
| `PREPARER_ID_MISSING` | no authorized producer set was pinned |
| `PREPARER_ID_MISMATCH` | signed receipt names a producer outside the receiver-held set |
| `EXPECTATION_NOT_RECEIVER_HELD` | value was fetched at check time or is not buyer-held before settlement |
| `REQUEST_BINDING_MISMATCH` | request, input, service, operation, version or purchase/fulfillment terms differ |
| `ACCEPTANCE_CRITERIA_MISSING` / `ACCEPTANCE_CRITERIA_MISMATCH` | required acceptance criteria are missing or differ from the receiver-held commitment |
| `OUTPUT_DIGEST_NOT_BOUND_TO_ORIGINAL_FULFILLMENT_RECORD` | a dynamic-output digest is not bound in the original fulfillment record |
| `RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF` | the only digest came from the recovery response after the original paid response was lost |
| `RECEIPT_SIGNATURE_INVALID` / `RECEIPT_SIGNATURE_UNVERIFIED` | signature is wrong or could not be checked |
| `DELIVERED_BYTES_DIGEST_MISMATCH` | bytes do not match the digest and length the receipt declares |

`EXPECTED_DIGEST_MISSING` is a finding about the receiver, never a licence to
accept the responder's declaration.

## 2. Expectation provenance

Every expectation is recorded with three independent facts:

1. whether the declared profile requires it;
2. whether it was independently established before settlement;
3. whether it remains unavailable, and why.

The source and timing vocabulary is closed:

- `source: "buyer_held_before_settlement"` with `establishedAt: "before_settlement"` is the only source accepted as an independent receiver expectation.
- `source: "fetched_at_check_time"` with `establishedAt: "check_time"` records a value the responder served at check time. It is not an independent expectation, even when the value equals the delivered bytes.
- `source: "recovery_response_only"` records a digest that exists only in a recovery response. It triggers `RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF`.
- `source: "unavailable"` records an expectation that cannot exist before execution, such as the output digest of a dynamically generated artifact.

The result includes `expectationCoverage.required`,
`expectationCoverage.independentlyEstablished`,
`expectationCoverage.notIndependentlyEstablished`,
`expectationCoverage.unavailable` and `expectationCoverage.sourceTiming`.

Failures that are about the expectation pin carry `scope: "expectation_pin"`
and `isDeliveryFailure: false`. A pin failure is not reported as a delivery
byte failure. Byte mismatch uses `scope: "delivery"`.

## 3. Three profiles

### 3.1 `pre-existing-artifact`

Where the artifact already exists before settlement, the receiver can hold:

- `expectedArtifactDigest`: SHA-256 over the exact artifact bytes;
- `authorizedPreparerIds`: a non-empty set of authorized producer ids;
- `requestDigest` and `purchaseTermsDigest`: the request and purchase terms.

All four are required. A missing expected digest or producer refuses. A
different producer refuses even when the bytes match. A receipt that names a
digest over substituted bytes is refused when that digest differs from the
receiver-held expected digest.

`status: "MATCH"` is returned only when every required expectation is
receiver-held, every comparison matches, and the receipt signature and byte
integrity checks pass.

### 3.2 `dynamic-output`

For inference, computation, generated reports and other on-demand services,
the exact output bytes may not exist before settlement. The receiver still
commits before settlement to what can exist:

- `authorizedPreparerIds` (permitted producer set);
- `requestDigest` and `inputDigest`;
- `service`, `operation` and `version`;
- `purchaseTermsDigest` and `fulfillmentTermsDigest`;
- `acceptanceCriteria`: id, version and SHA-256 digest of the criteria;
- the comparator id and version recorded on the receipt, when evaluation is supported.

`expectedArtifactDigest` is recorded as
`INHERENTLY_UNAVAILABLE_BEFORE_EXECUTION`. It is not treated as a missing
required expectation and never becomes a verified expectation match.

The output digest is carried by the original fulfillment record with
`outputDigestSource: "original_fulfillment_record"`, bound to the previously
established expectations. A conforming result uses `status: "BOUND"`, not
`MATCH`, and sets
`properties.outputDigestPreSettlementExpectation` to
`NOT_APPLICABLE_INHERENTLY_UNAVAILABLE`.

Agreement compliance and semantic correctness remain separate properties. A
comparator outcome of `pass`, `fail` or `undetermined` belongs to that separate
evaluation and is not promoted into this profile's match.

### 3.3 `recovery`

Once an original fulfillment record exists, recovery preserves artifact
identity, purchase binding and producer attribution. Where the original paid
response was lost before the buyer received an artifact digest, a digest
supplied exclusively by the recovery response cannot independently establish
that the recovered bytes are the original bytes.

That case returns `status: "UNDETERMINED"` with the named boundary
`RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF` and
`failure.scope: "recovery_evidence_boundary"`. The signature may verify and
the bytes may match the receipt's own declaration; neither fact closes the
boundary.

## 4. Result shape

Each case result has:

- `spec`: `CG-X402-RE/1`;
- `profile` and `caseId`;
- `status`: `MATCH`, `REFUSED`, `BOUND` or `UNDETERMINED`;
- `codes`: named refusal codes;
- `evidenceBoundaries`: named evidence boundaries;
- `failure`: `{ code, scope, isDeliveryFailure }` or `null`;
- `checks`: named checks with `PASS`, `FAIL`, `NOT_RUN` or `NOT_ESTABLISHED`;
- `expectationCoverage`: required, independently established, unavailable and source/timing records;
- `properties`: receipt signature, delivered-byte integrity, digests, recovery boundary and explicit out-of-scope fields.

`properties.paymentSettled` and `properties.deliveryOccurred` are always
`NOT_CHECKED_OUT_OF_SCOPE`. `agreementCompliance` and `semanticCorrectness`
are always `SEPARATE_PROPERTY_NOT_GRADED_HERE`.

## 5. Offline fixtures

The packet `examples/x402-receiver-bound-expectation/` contains seven synthetic
cases, a pinned manifest, SHA-256 checksums and an offline verifier:

1. `pre-existing-positive-control` -> `MATCH`.
2. `pre-existing-self-consistent-substitution` -> `REFUSED` with `EXPECTED_DIGEST_MISMATCH`; signature and byte integrity still pass.
3. `pre-existing-missing-receiver-expectation` -> `REFUSED` with `EXPECTED_DIGEST_MISSING` and `PREPARER_ID_MISSING`.
4. `pre-existing-unauthorized-preparer` -> `REFUSED` with `PREPARER_ID_MISMATCH`.
5. `pre-existing-fetched-at-check-time` -> `REFUSED` with `EXPECTATION_NOT_RECEIVER_HELD`.
6. `dynamic-output-bound-pre-settlement` -> `BOUND`; output digest is inherently unavailable before execution and bound in the original fulfillment record.
7. `recovery-supplied-digest-only` -> `UNDETERMINED` with `RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF`.

Replay from a CoreGuard checkout:

```bash
node examples/x402-receiver-bound-expectation/verify.mjs
```

The verifier checks `MANIFEST.sha256`, replays all seven cases, compares the
full result against `expected-results.json`, and asserts the boundary
invariants. It uses Node standard-library primitives only.

The report-side twin measured by Selliksss in #4774 shows why provenance alone
is not enough: a reported id one character short is internally consistent and
still wrong against the transaction its own action returned. The same
discipline applies here: exact comparison against the independently held
reference, or a named finding.

## 6. What this profile does not claim

- It is not a facilitator, ledger, wallet, HTTP server, artifact store or
  recovery service.
- It does not verify settlement, chain inclusion, delivery, refunds or leases.
- It does not decide whether work is good or semantically correct.
- It does not claim adoption, a live integration, an independent audit,
  funding or a partnership.
- `MATCH`, `BOUND` and `PASS` are not safety claims. `VERIFIED != SAFE`.
