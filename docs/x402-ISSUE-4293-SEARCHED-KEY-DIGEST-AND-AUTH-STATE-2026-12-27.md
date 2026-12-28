# x402 issue #4293 - searched-key digest, fold counterfactual and the cancellation catch

**Target:** [x402-foundation/x402#4293](https://github.com/x402-foundation/x402/issues/4293), VoiceScapee comment [8120177403](https://github.com/x402-foundation/x402/issues/4293#issuecomment-8120177403) and Selliksss comment [8122215828](https://github.com/x402-foundation/x402/issues/4293#issuecomment-8122215828)
**Date:** 2026-12-27
**Status:** two additive packet cuts; offline, caller-supplied evidence only
**Correction:** the auth-state v0.1 bare readable-absence path is superseded by `x402-auth-state-v0.2` (see [auth-state coverage correction](x402-ISSUE-4293-AUTH-STATE-COVERAGE-CORRECTION-2026-12-27.md)); bare absence now stays a hold until coverage with a read position is proven or a readable `AuthorizationCanceled` event crosses 60 s.
**Boundary:** no network, no wallet, no signer, no RPC, no mirror-node call, no
settlement, no wall clock and no production claim. `VERIFIED != SAFE`;
`PASS != SAFE`.

## 1. Selliksss's observation: the denominator was a claim the reader had to take

In v0.3 the public summary printed `3/14` with `scope.on: "raw_not_folded"` and
no way for a reader without the raw key to recompute it or tell whether a
folded key would move a row between branches. v0.3 stays frozen in the tree;
v0.4 is the additive cut that closes both gaps.

### 1.1 Searched-key digest beside the count

Every row that reached the rail search prints:

```
searchedKeyDigest = sha256(utf8("cg-x402-searched-key-digest/1\u0000" + raw transactionId))
```

`branchSummary.bySearchedKey` groups absence claims by that digest:

| Digest (prefix) | Absence claims | With near entry | Ratio |
|---|---:|---:|---:|
| `5c8ee960...` (main key) | 14 | 2 | 2/14 |
| `3d4fcd16...` | 1 | 1 | 1/1 |
| `ff7e8c57...` | 1 | 1 | 1/1 |
| **Total** | **16** | **4** | **4/16** |

`denominatorReconciles: true` (14+1+1 = 16, 2+1+1 = 4). The raw key never
enters the summary; a stranger hashes a candidate key with the printed basis
and checks the denominator without seeing whose transaction it was.

### 1.2 Fold counterfactual

For every near/absence row, `foldCounterfactual` reruns the same pinned near
scope on the `cg-x402-txkey-canon/1` canonical key against canonical entries:
counts, branches, both key digests, and `foldWouldMoveBetweenBranches`.
Identity binding is unchanged.

| Row | Raw near | Canonical near | Raw branch | Canonical branch | Moves |
|---|---:|---:|---|---|---|
| `raw-absence-folded-key-finds-near` | 0 | 1 | absence_path | near_entry_present | yes |
| `near-row-folded-key-moves-to-absence` | 1 | 0 | near_entry_present | absence_path | yes |
| `near-entry-one-edit-holds-named` | 1 | 1 | near_entry_present | near_entry_present | no |

Summary over the 30-vector packet: 16 rows checked, raw near rows 4, canonical
near rows 4, **2 rows would move** (one in each direction). That is the answer
to "whether a folded key would have moved a row between branches": yes, and it
is now counted and printed, not left to the reader.

## 2. VoiceScapee's January rows: the cancellation catch

`CG-X402-AUTH-STATE/1` (`x402-auth-state-v0.1`) adds reference rows named from
her paragraph. They grade the rule from the wording, not her captured payloads;
captured rows land beside these vectors and disagreements are published as
diffs.

| Row (her January name) | Status | Verdict / rule |
|---|---|---|
| `authorization-bit-never-paid` | 409 fresh, 402 after 60 s | bit is never payment evidence; readable absence after 60 s earns not-paid |
| `canceled-observation-pending-hold` | 409 at 59 s, 402 at 60 s | 409 + `Retry-After: 2` + cold check, never `can_still_be_paid`; 60 s inclusive earns not-paid |
| `unreadable-event-holds` | 409 then 503 | never 200; fresh 409 with `Retry-After: 2`, stuck 503 with none |
| `already-paid-before-signing` | 200 | `alreadyPaid: true` named with source; no new signing |
| `recovery-names-settlement` | 200 or conflict 503 | `recovery.settlement` named beside result; disagreement with `alreadyPaid` holds 503 |
| `finality-cause-split` | unchanged | already in v0.3 and preserved in v0.4 (omitted vs declared-false vs malformed; legacy `unknown_cause`, regrade refused) |
| `near-entry-supplier-only` | v0.3 + v0.4 | ids stay with key supplier; v0.4 adds digest per denominator group and fold counterfactual |

Measured: 12/12 vectors; by status 200 = 3, 402 = 2, 409 = 4, 503 = 3;
`neverEmitsCanStillBePaid: true`; `authorizationBitNeverPaymentEvidence: true`.
Every row prints `trustScope`: no wall clock, no chain check, no second node,
bit not payment evidence, event decides.

Rail identity consumption also prints on every row: Hedera is
`consensus_txid` with `cancelFreesIdentity: false` and
`feesChargedOnConsensus: true` (no cancel-frees-it row on that rail); EVM is
`authorization_nonce` with `cancelFreesIdentity: true`.

### 2.1 Correction: v0.2 keeps bare readable absence a hold

The v0.1 table above records what v0.1 encoded; it is frozen and stays in the
tree. The active cut is now `x402-auth-state-v0.2` (19 vectors, 19/19, packet
77,496 bytes sha256
`6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17`,
report 45,754 bytes sha256
`3d79533e691a5da50f31e61039c7bddc9c8238232f94f66804baa631845c9aaa`).
A readable read with no events never earns 402 or `freshAttemptAllowed` on
elapsed time alone: without proven coverage it holds at 409 fresh and 503
stuck. Proven coverage is `coverage: { sinceChainTime, readPosition: { node,
at } }` or `evidenceSinceChainTime` plus a top-level `readPosition`, with
`since <= at <= decision`. A readable `AuthorizationCanceled` event crossing
60 s still earns 402 on its own. See
[auth-state coverage correction](x402-ISSUE-4293-AUTH-STATE-COVERAGE-CORRECTION-2026-12-27.md).

## 3. Files and measured checks

v0.4 (resign-evidence):

- Packet: `spec/x402-resign-evidence-v0.4.json` — 102,903 bytes, sha256
  `2a6a9eae481a6f650d41bbec000d21570f93fae19f30f4e06440b217dea28865`
- Pointer doc: `spec/x402-resign-evidence-v0.4.md`
- Node leg: `packages/x402/resign-evidence-v04.mjs`
- Python leg: `implementations/python/x402_resign_evidence_v04.py`
- Sync guard: `scripts/x402-resign-evidence-v04-sync.mjs` — 3/3
- Builder: `scripts/build-x402-resign-evidence-v04-packet.mjs`
- Tests: `test/integrations/x402-resign-evidence-v04.test.mjs` (5/5),
  `test/canonicalization/x402-resign-evidence-v04-sync.test.mjs` (2/2)
- Report: 52,823 bytes, sha256
  `83c317ee7e24d0ef9993c2709cf33813deac6ee505b9306fae94256f9ce691fa`,
  Node and Python byte-identical, 30/30.

Auth-state v0.1:

- Packet: `spec/x402-auth-state-v0.1.json` — 42,089 bytes, sha256
  `cda7d4af971725b8120d16e9757232e128c4ad299e19a81d0696f38dd9ebf909`
- Pointer doc: `spec/x402-auth-state-v0.1.md`
- Module: `packages/x402/auth-state.mjs`
- Builder: `scripts/build-x402-auth-state-packet.mjs`
- Tests: `test/integrations/x402-auth-state.test.mjs` (7/7)
- Report: 24,025 bytes (CLI stdout, trailing newline included), sha256
  `7dc8aa16f6cf95fc473781364556fb626df052ae09e3d11dd9c74d9691b207af`, 12/12.

Focused suites total: 14/14 pass across the three files. v0.1, v0.2 and v0.3
stay untouched.

## 4. Reproduce

```
node packages/x402/resign-evidence-v03.mjs --packet spec/x402-resign-evidence-v0.3.json
node packages/x402/resign-evidence-v04.mjs --packet spec/x402-resign-evidence-v0.4.json
python3 implementations/python/x402_resign_evidence_v04.py --packet spec/x402-resign-evidence-v0.4.json
node packages/x402/auth-state.mjs --packet spec/x402-auth-state-v0.1.json
node scripts/x402-resign-evidence-v04-sync.mjs
node --test test/integrations/x402-resign-evidence-v04.test.mjs test/canonicalization/x402-resign-evidence-v04-sync.test.mjs test/integrations/x402-auth-state.test.mjs
```

Offline only; no network, no keys, no funds. `VERIFIED != SAFE`; `PASS != SAFE`.
