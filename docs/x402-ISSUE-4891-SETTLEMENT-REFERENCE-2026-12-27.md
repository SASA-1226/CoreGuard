# x402 issue #4891 - settlement reference and observation record (v0.1)

**Target:** [x402-foundation/x402#4891](https://github.com/x402-foundation/x402/issues/4891) and PR [#4913](https://github.com/x402-foundation/x402/pull/4913)
**Date:** 2026-12-27
**Status:** draft reference packet + offline checker; no maintainer endorsement or PR approval claimed
**Boundary:** no network, no chain client, no signer, no funds, no settlement, no finality claim. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What the thread and PR settled

PR #4913 adds an optional typed `reference` beside `SettleResponse.transaction`
with a closed type set (`tx_hash`, `commitment`, `clearing_digest`,
`psp_reference`, `none`), outcome-first grading (`success` + `errorReason`,
`settlement_pending` non-terminal), unknown for omitted/unlisted types,
`none` only beside `success: true`, `reference` required wherever
`transaction` is non-empty, byte-equal agreement with no normalization, and
check methods left to the reader's observation record.

The review at `c2f5e72f` left four open cells, all outside the merged text so
far: the canonical form for `tx_hash` names no referent (EVM lowercase
`0x` + 64 hex, Solana base58); `clearing_digest` should point at the bytes the
clearing binding already defines, and `psp_reference` has no in-tree issuer
source yet; response-network disagreement with PaymentRequirements has no
hold rule; and the observation states stay in the evidence record, not in
`SettleResponse`.

## 2. What CoreGuard added

`CG-X402-SETTLEMENT-REFERENCE/1` turns those rules into an offline checker
and an append-only observation record.

Files:

- Packet: `spec/x402-settlement-reference-v0.1.json` - 47,794 bytes, sha256
  `6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276`.
- Pointer doc: `spec/x402-settlement-reference-v0.1.md`.
- Implementation: `packages/x402/settlement-reference.mjs`.
- Tests: `test/integrations/x402-settlement-reference.test.mjs` (4).

### 2.1 Reference grading rows

| Row | Outcome from envelope | Grade | Actionable / hold |
|---|---|---|---|
| `reference` omitted, `type` omitted, type unlisted | settled / pending / failed | `unknown` | not actionable, not malformed |
| `none` beside `success: true`, empty `transaction`, no value/qualifier | settled | `none_declared` | yes / no |
| `none` beside failure, non-empty `transaction`, value, or qualifier | any | `malformed` | no / yes |
| non-canonical value or legacy `transaction` | any | `malformed` (`noncanonical_*`) | no / yes |
| legacy and typed both present, both canonical, byte-unequal | any | `malformed` (`legacy_typed_disagreement`, both forms printed) | no / yes |
| typed handle on `settlement_pending` or failed row | pending / failed | `typed` | no / no (handle valid, not a success claim) |
| `tx_hash` typed on EVM / Solana | settled | `typed`, checkable | yes / no |
| `clearing_digest` with `algorithm: "sha256"` | settled | `typed`, checkable; algorithm and bytes covered named | yes / no |
| `psp_reference` with versioned `issuer` | settled | `typed`, not chain-checkable; issuer named | yes / no |
| `commitment` with known scheme | settled | `typed`, canonical form from scheme | yes / no |
| missing/empty value, missing qualifier, unknown scheme, wrong network | any | malformed or unknown as the PR rules state | held or unknown |

### 2.2 Canonical forms checked

| Type | Canonical rule | Unknown / malformed split |
|---|---|---|
| `tx_hash` on `eip155:*` | `evm-txhash-0x64hex-lowercase`: `^0x[0-9a-f]{64}$` | uppercase or padded is malformed; never normalized |
| `tx_hash` on `solana:*` | `solana-signature-base58`: `^[1-9A-HJ-NP-Za-km-z]{64,88}$` | other spelling is malformed |
| `tx_hash` other network | none defined | unknown (`canonical_form_undefined_for_network`) |
| `commitment` | supplied by the recognized scheme id | missing scheme or unknown scheme is unknown |
| `clearing_digest` | `sha256` over `^0x[0-9a-f]{64}$` (clearing binding section 4.4) | missing or unknown algorithm is unknown |
| `psp_reference` | issuer-defined, no whitespace | missing issuer is unknown |
| `none` | no value, no qualifier, only beside success and empty `transaction` | otherwise malformed |

Network scoping holds: a response `network` that differs from
`requirements.network` is `network_mismatch` (malformed), and `tx_hash` beside
an empty `transaction` is malformed while `commitment` may sit beside an
empty `transaction`.

### 2.3 Observation record (appended, never overwritten)

`recordObservation` derives one state and appends it with `reference`,
`network` and `position` (`chainId`, `blockNumber`, `blockHash`, `txHash`,
optional `logIndex`) together.

| State | Derived when | Next action | Actionable | Terminal |
|---|---|---|---|---|
| `VERIFIED` | success receipt, matching payer/payee/amount, position block hash equals canonical anchor block hash | `act_only_on_verified` | yes | no |
| `PENDING` | no receipt yet, or `settlement_pending` | `lookup_same_reference_later_no_retry` | no | no |
| `STALE` | block hash at height differs, or log removed | `re_anchor_same_reference` | no | no |
| `UNKNOWN` | timeout, lookup failed, malformed answer, missing position/anchor/expectations | `retry_same_lookup` (with the missing item named) | no | no |
| `REFUSED` | reverted, invalid state, transfer mismatch, wrong chain, invalid request | `do_not_retry_payment` | no | yes |

`licensesFreshPayment` is false in every state. A transition such as
`PENDING` then `VERIFIED` appends two entries and preserves the first.

## 3. Measured result

`node packages/x402/settlement-reference.mjs --packet
spec/x402-settlement-reference-v0.1.json` runs 44 vectors (32 settle, 12
observation): **44/44**, 0 failed. Focused tests: 4/4. Negative controls
include flipping an uppercase-hash expectation to `typed` (the packet fails),
confirming an uppercase hash is not accepted as typed, and confirming
`recordObservation` / `gradeSettleResponse` do not mutate their inputs and
that a prior `PENDING` entry survives beside the appended `VERIFIED` entry.

## 4. Notes for PR #4913

- **Canonical form.** State lowercase `0x` + 64 hex for EVM `tx_hash` and
  base58 for Solana, and grade a network with no defined form `unknown`
  rather than guessing; the checker implements both.
- **Checkable fields.** For `clearing_digest`, `sha256` over the 32-byte
  digest from clearing section 4.4; for `psp_reference`, a versioned `issuer`
  beside the value; for `commitment`, the versioned scheme id.
- **Network disagreement.** If the response `network` differs from the
  PaymentRequirements `network`, hold as malformed; do not select either.
- **Observation states.** Keep them out of `SettleResponse`; append them to
  the evidence record with reference, network and position together.

## 5. Reproduce

Run the vector packet and focused tests:

    node packages/x402/settlement-reference.mjs --packet spec/x402-settlement-reference-v0.1.json
    node --test test/integrations/x402-settlement-reference.test.mjs

Offline only: no network, no keys, no funds. `VERIFIED != SAFE`.
