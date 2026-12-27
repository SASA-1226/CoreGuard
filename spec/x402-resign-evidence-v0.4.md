# x402 client re-sign evidence gate - v0.4 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-resign-evidence-v0.4` - **Spec id:** `CG-X402-RESIGN-EVIDENCE/1`
**Supersedes:** `x402-resign-evidence-v0.3` (kept unchanged as history)
**Frozen bytes:** [`x402-resign-evidence-v0.4.json`](x402-resign-evidence-v0.4.json) - 102,903 bytes
**Digest:** `2a6a9eae481a6f650d41bbec000d21570f93fae19f30f4e06440b217dea28865`

Additive over v0.3 after Selliksss's near-entry denominator observation in
x402 issue #4293. The 28 v0.3 vectors keep their v0.3 verdicts, actions,
hold causes, binding and near lists. Two fields are added to every result,
plus two vectors that exercise both directions of the fold counterfactual.

## What v0.4 adds

1. **Searched-key digest beside the denominator.**
   - Every row prints `searchedKeyDigest = sha256(utf8("cg-x402-searched-key-digest/1\u0000" + raw transactionId))`.
   - `branchSummary.bySearchedKey` groups absence claims by that digest and
     prints `absenceClaims`, `absenceClaimsWithNearEntry` and the ratio per
     group, sorted by digest. `denominatorReconciles` confirms the groups sum
     to the overall numbers. The raw search key never enters the summary.
   - Basis id: `cg-x402-searched-key-digest/1`, version 1, sha256, input
     `raw_transactionId`, utf-8. A stranger holding a candidate key recomputes
     the digest and checks the denominator without seeing whose transaction it
     was.

2. **Fold counterfactual.**
   - For every near/absence row, `foldCounterfactual` measures the same pinned
     near scope twice: raw key vs raw entries, and `cg-x402-txkey-canon/1`
     canonical key vs canonical entries.
   - Prints `rawNearCount`, `canonicalNearCount`, `rawBranch`,
     `canonicalBranch`, both key digests and
     `foldWouldMoveBetweenBranches`. Identity binding is unchanged.
   - `branchSummary.foldCounterfactual` prints `rowsChecked`, `rawNearRows`,
     `canonicalNearRows` and `rowsThatWouldMove`.

## Measured result

- Packet: 30 vectors, 30/30 pass; 102,903 bytes, sha256
  `2a6a9eae481a6f650d41bbec000d21570f93fae19f30f4e06440b217dea28865`.
- Canonical report: 52,823 bytes, sha256
  `83c317ee7e24d0ef9993c2709cf33813deac6ee505b9306fae94256f9ce691fa`,
  Node and Python byte-identical.
- `branchSummary`: `absenceClaims: 16`, `absenceClaimsWithNearEntry: 4`,
  ratio `4/16`; three digest groups (14 claims 2/14 for the main key, then
  1/1 and 1/1; 14+1+1=16, 2+1+1=4, `denominatorReconciles: true`);
  `foldCounterfactual`: 16 rows checked, raw near rows 4, canonical near rows
  4, rows that would move 2 (one absence -> near, one near -> absence).
- Sync guard: 3/3 (`packet_digest`, `packet_shape`, `runtime_parity`).
- Focused tests: v0.4 integration 5/5, v0.4 sync 2/2, auth-state 7/7.

## Files

- Packet: `spec/x402-resign-evidence-v0.4.json`
- This file: `spec/x402-resign-evidence-v0.4.md`
- Node leg: `packages/x402/resign-evidence-v04.mjs`
- Python leg: `implementations/python/x402_resign_evidence_v04.py`
- Sync guard: `scripts/x402-resign-evidence-v04-sync.mjs`
- Packet builder: `scripts/build-x402-resign-evidence-v04-packet.mjs`
- Tests: `test/integrations/x402-resign-evidence-v04.test.mjs`,
  `test/canonicalization/x402-resign-evidence-v04-sync.test.mjs`

## Vectors (30)

The 28 v0.3 vector ids in order, plus:

29. `raw-absence-folded-key-finds-near`
30. `near-row-folded-key-moves-to-absence`

## Boundary

Caller-supplied money-side evidence only. No network, no signer, no
facilitator, no mirror-node call, no settlement and no finality claim.
`finalized: true` remains a caller claim, not a verifier-established fact.
Near-entry ids stay with the key supplier; the public summary carries counts,
the searched-key digest per group and the pinned scope, never the raw key.
`VERIFIED != SAFE`; `PASS != SAFE`.
