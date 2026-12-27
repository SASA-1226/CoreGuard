# x402 settlement reference and observation record - v0.1 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-settlement-reference-v0.1` - **Spec id:** `CG-X402-SETTLEMENT-REFERENCE/1`
**Frozen bytes:** [`x402-settlement-reference-v0.1.json`](x402-settlement-reference-v0.1.json) - 47,794 bytes
**Digest:** `6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276`

This packet is the executable form of the rules converged on under x402 issue
#4891 and the §5.3.3 text in PR #4913, plus the observation record that reads
a reference. It keeps two axes separate: what the reference IS (closed type
set) and how far observation of it has got (five states, appended).

## Files

- Packet: `spec/x402-settlement-reference-v0.1.json` - 47,794 bytes, sha256
  `6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276`.
- Implementation: `packages/x402/settlement-reference.mjs` (offline, no network).
- Tests: `test/integrations/x402-settlement-reference.test.mjs`.
- Report: `docs/x402-ISSUE-4891-SETTLEMENT-REFERENCE-2026-12-27.md`.

## Closed type set

`tx_hash`, `commitment`, `clearing_digest`, `psp_reference`, `none`.
An omitted reference, omitted type, non-string type or unlisted type grades
`unknown`, never `tx_hash`. `none` is a declared absence and distinct from
omitted.

## Core rules encoded

1. Outcome comes from `success` + `errorReason` first; `settlement_pending`
   is non-terminal; reference presence or type is never a success claim.
2. `reference` emitted by a binding is required wherever `transaction` is
   non-empty, including failure and `settlement_pending` rows, and on settled
   rows whose scheme defines `commitment` or `none` beside an empty
   `transaction`. A reader still grades an omitted reference `unknown`.
3. `none` is valid only beside `success: true`, an empty `transaction`, no
   `value` and no qualifier (`scheme`, `algorithm`, `issuer`); otherwise
   malformed.
4. `value` is required and non-empty for every non-`none` type. Missing or
   empty value is malformed, not unknown.
5. When `reference.type` is not `none` and `transaction` is non-empty, each
   field is first checked individually for canonical form, then compared
   byte-equal. Disagreement is malformed and prints both forms; nothing is
   normalized to make them agree. `tx_hash`, `clearing_digest` and
   `psp_reference` beside an empty transaction are malformed; `commitment`
   may sit beside an empty transaction.
6. Canonical form is accept-or-hold: never lowercase, pad, strip or re-encode
   before deciding. A non-canonical value is malformed, distinct from both
   settled and failed.
7. Missing qualifier (`scheme` for `commitment`, `algorithm` for
   `clearing_digest`, `issuer` for `psp_reference`) or an unrecognized
   commitment scheme grades `unknown`.
8. Response `network` disagreement with the PaymentRequirements `network`
   holds as malformed (`network_mismatch`).
9. Check method (transfer fields, payment proof, view key) belongs to the
   observation, not to `reference.type` and not to `SettleResponse`.

## Canonical forms implemented

| Type | Rule |
|---|---|
| `tx_hash` on `eip155:*` | `evm-txhash-0x64hex-lowercase`: `^0x[0-9a-f]{64}$` |
| `tx_hash` on `solana:*` | `solana-signature-base58`: `^[1-9A-HJ-NP-Za-km-z]{64,88}$` |
| `tx_hash` other network | unknown (`canonical_form_undefined_for_network`) |
| `commitment` | canonical form from the recognized scheme id; unrecognized scheme is unknown |
| `clearing_digest` | `sha256` only: `^0x[0-9a-f]{64}$` over the clearing payment request digest (clearing section 4.4) |
| `psp_reference` | issuer-defined; no whitespace; issuer printed beside the value |
| `none` | no value, no qualifier, only beside `success: true` and empty `transaction` |

## Observation record

`recordObservation({ reference, network, priorObservations?, observation })`
derives one of five states and appends it; prior states are preserved and the
input is never mutated. Each entry carries `reference`, `network` and
`position` (`chainId`, `blockNumber`, `blockHash`, `txHash`, optional
`logIndex`) together.

| State | Meaning | Next action | Actionable | Terminal |
|---|---|---|---|---|
| `VERIFIED` | receipt success, transfer matches payer/payee/amount, position block hash equals canonical anchor block hash | `act_only_on_verified` | yes | no |
| `PENDING` | no receipt yet, or `settlement_pending` broadcast | `lookup_same_reference_later_no_retry` | no | no |
| `STALE` | block hash at height differs from canonical anchor, or log removed | `re_anchor_same_reference` | no | no |
| `UNKNOWN` | timeout, lookup failed, malformed answer, position or anchor missing | `retry_same_lookup` (with position/anchor/expectations when missing) | no | no |
| `REFUSED` | reverted, invalid_transaction_state, transfer mismatch, wrong chain, invalid request | `do_not_retry_payment` | no | yes |

`licensesFreshPayment` is false in every state. `REFUSED` is the only terminal
negative; `STALE` and `UNKNOWN` are coverage findings with different repairs.

## Vectors (44)

32 settle vectors (unknown/omitted/unlisted, canonical typed rows,
accept-or-hold malformed rows, `none` rules, qualifiers, legacy/typed
agreement, network scoping, pending/failed handles) and 12 observation
vectors (five states, missing position, append preserving a prior `PENDING`
beside `VERIFIED`, missing record reference). `runPacket` reports 44/44.

## Boundary

Offline reference grader and observation record only. No network, no chain
client, no signer, no settlement and no finality claim. A reference names
what to look up; outcome comes from `success` + `errorReason` first. Only
`VERIFIED` is actionable. `VERIFIED != SAFE`; `PASS != SAFE`.
