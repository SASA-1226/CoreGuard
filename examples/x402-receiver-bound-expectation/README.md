# x402 receiver-bound expectation fixtures

Offline synthetic fixtures for the fifth property in x402 #4774: a
self-consistent artifact is still not an authorized artifact.

Profile: `CG-X402-RE/1` (`spec/x402-receiver-bound-expectation-v0.1.md`)
Issue: https://github.com/x402-foundation/x402/issues/4774

This directory answers the profile split raised by @ronnikc and the two
negative controls proposed by @EslaM-X:

- a positive control using the original authorized artifact and producer;
- a self-consistent substitution negative control, re-signed consistently;
- a missing receiver expectation negative control that fails closed;
- a dynamic-output case where the final digest is legitimately unavailable
  before execution;
- a recovery case where a digest supplied only by the recovery response cannot
  prove the recovered bytes are the original bytes;
- extra checks for an unauthorized producer and a check-time-fetched
  expectation.

## Replay

From a CoreGuard checkout pinned to the commit linked in #4774:

```bash
node examples/x402-receiver-bound-expectation/verify.mjs
```

Verify the file hashes separately from inside this directory:

```bash
cd examples/x402-receiver-bound-expectation
sha256sum -c MANIFEST.sha256
```

The verifier checks `MANIFEST.sha256`, replays all seven fixture cases against
the reference evaluator, compares every full result with
`expected-results.json`, and asserts the boundary invariants. It uses Node
standard-library primitives only: no network, no wallet, no chain access, no
payment.

## Cases

| Case | Status | Finding |
|---|---|---|
| `pre-existing-positive-control` | `MATCH` | Original bytes, authorized producer, request and purchase terms match receiver-held expectations. |
| `pre-existing-self-consistent-substitution` | `REFUSED` | `EXPECTED_DIGEST_MISMATCH`; receipt signature and byte integrity still pass, so only the receiver-held digest refuses it. |
| `pre-existing-missing-receiver-expectation` | `REFUSED` | `EXPECTED_DIGEST_MISSING` and `PREPARER_ID_MISSING`; no fallback to responder declarations. |
| `pre-existing-unauthorized-preparer` | `REFUSED` | `PREPARER_ID_MISMATCH`; bytes match, producer falls outside the receiver-held set. |
| `pre-existing-fetched-at-check-time` | `REFUSED` | `EXPECTATION_NOT_RECEIVER_HELD`; a matching value fetched at check time is not a pre-settlement expectation. |
| `dynamic-output-bound-pre-settlement` | `BOUND` | Pre-settlement expectations match; output digest is inherently unavailable before execution and is bound in the original fulfillment record. |
| `recovery-supplied-digest-only` | `UNDETERMINED` | `RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF`; a recovery-only digest is its own evidence boundary. |

## What the result records

Every case result records:

- `status`: `MATCH`, `REFUSED`, `BOUND` or `UNDETERMINED`;
- named `codes` and `evidenceBoundaries`;
- `failure.scope` (`expectation_pin`, `delivery`, `receipt` or
  `recovery_evidence_boundary`) and `isDeliveryFailure`, so a pin problem is
  never read as a delivery-byte failure;
- `expectationCoverage`: what the profile required, what was independently
  established before settlement, what was not independent, what is unavailable
  and why, plus per-field source and timing;
- `properties`: signature, byte integrity, output-digest binding, recovery
  proof boundary, and explicit out-of-scope fields.

For dynamic output, the result is `BOUND`, never `MATCH`. The output digest is
recorded as bound in the original fulfillment record and is never promoted to
a pre-settlement expectation match. For the recovery-only case, the result is
`UNDETERMINED`; a valid signature and matching bytes do not close the
boundary.

## Files

- `fixtures/cases.json`: synthetic receiver expectations, signed receipts,
  exact delivered bytes (base64) and the synthetic verification public key.
- `expected-results.json`: pinned full result for each case.
- `verify.mjs`: manifest check, replay and invariant verifier.
- `MANIFEST.sha256`: SHA-256 for this bundle and the profile implementation,
  companion module and spec.

The receipts are signed with a synthetic fixture key whose public key is in
`fixtures/cases.json`. The private key is not part of the bundle.

## Boundary

This bundle is synthetic offline evidence for one property only. It does not
check settlement, chain inclusion, delivery, refunds, leases, agreement
compliance or semantic correctness. `MATCH`, `BOUND` and `PASS` are not safety
claims. `VERIFIED != SAFE; PASS != SAFE`.

Profile: `spec/x402-receiver-bound-expectation-v0.1.md`
Implementation: `packages/x402/receiver-expectation.mjs`
Companion: `spec/x402-delivery-recovery-v0.1.md`
