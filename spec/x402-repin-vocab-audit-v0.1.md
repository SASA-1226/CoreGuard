# x402 controlled vocabulary re-pin audit v0.1 (`CG-X402-REPIN/2`)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2027-01-02
**Profile id:** `CG-X402-REPIN/2` - **Audit schema:** `CG-X402-REPIN-VOCAB-AUDIT/1`
**Target:** [x402-foundation/x402#4293](https://github.com/x402-foundation/x402/issues/4293) (verify402)
**Pinned evidence:** [`examples/x402-issue-4293/repin-audit/evidence-df10aec-to-c47dd8f.json`](../examples/x402-issue-4293/repin-audit/evidence-df10aec-to-c47dd8f.json)

> **Boundary in one sentence.** Offline, this profile audits the verify402
> re-pin to `c47dd8f`, where both hosts move and six rule-adjacent files are
> edited on purpose: it pins every changed blob, validates every added and
> removed line of the controlled edits, keeps the other thirteen protected
> files byte-identical, and prints categories beside both pins separately. It
> is not a live run, not a settlement check and not a safety claim.
> `VERIFIED != SAFE; PASS != SAFE.`

## 1. Why a second profile

`CG-X402-REPIN/1` audited `3f64f48 -> df10aec`, where production moved for
website, documentation, version labels and the free LCX example while the test
host stayed on `3f64f48` and all 18 protected payment/recovery/rule surfaces
were byte-identical.

This move is different: production moves `df10aec -> c47dd8f`, test moves
`3f64f48 -> c47dd8f`, and six rule-adjacent files change on purpose to rename
a paid status vocabulary and tighten a preflight sentence. A profile that
demands byte-identical protected surfaces would reject the intended fix. A
profile that simply ignores those six files would let a terms change hide
inside the rename. `CG-X402-REPIN/2` takes neither exit:

- 13 protected files remain byte-identical and blob-pinned;
- the 5 protected files edited are blob-pinned before/after and validated line
  by line against an exact added/removed-line allowlist;
- `src/server.mjs` (shared route file, not one of the 18 protected modules) is
  constrained the same way, including its cumulative test-host patch;
- `src/routers.mjs` receives only the already-audited 8-line LCX helper on the
  test host;
- every other changed path must classify under a non-terms category;
- the notice's file list must equal the production diff exactly, and both host
  pins must be named separately.

## 2. Inputs (`CG-X402-REPIN-VOCAB-AUDIT/1`)

A JSON evidence object with:

- `auditSchema`: `CG-X402-REPIN-VOCAB-AUDIT/1`.
- `repository`: `a32116150-ctrl/verify402`.
- `notice`: `declaredBy`, `claimedScope`, `productionBefore`, `productionAfter`,
  `testBefore`, `testAfter`, `headCommit`, `testInstanceStays` (false here),
  `listedFiles` (the notice's exact production file list), `statedUnchanged`,
  plus comment metadata.
- `moves.production` and `moves.test`: each with `baseCommit`, `headCommit`,
  `compareStatus`, `aheadBy`, `behindBy`, `mergeBase`, `treeBefore`,
  `treeAfter`, `diffBytes`, `diffSha256`, linear `commits[]`, and
  `changedFiles[]` (`path`, `status`, `additions`, `deletions`, `blobBefore`,
  `blobAfter`).
- `priorMove`: reference to the already-merged `CG-X402-REPIN/1` evidence for
  `3f64f48 -> df10aec` (path, SHA-256, file count, overlap, union count).
- `frozenPacket`: `x402-auth-state-v0.2`, 77,496 bytes, SHA-256
  `6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17`.
- `protectedSurfaces[]`: all 18 paths with `blobBefore` and `blobAfter`.
- `controlledPatches[]`: `{ move, path, patch }` for the six controlled files
  on both moves (12 patches).
- `sharedFilePatches[]`: `{ move: "test", path: "src/routers.mjs", patch }`.
- `vocabulary`: before/after state rows, recovery hold, limits, preflight
  wording and frozen-packet alignment.

Malformed evidence (wrong schema, missing pin, bad SHA, non-integer counts,
missing arrays) throws with code `INVALID_AUDIT_EVIDENCE`; it never grades as
a pass.

## 3. Rules

### 3.1 Pins and moves

- Pinned production base `df10aecc65c825660c44af7096bf4eb298ac0ac7`, pinned test
  base `3f64f4805647fab046e9efd90601b51564438e09`, pinned head
  `c47dd8f5bf4e6d6d73de42b6e9f77675cb0f38ce`.
- Both hosts must move; both must end on the pinned head; both pins print
  separately, even though they end on the same commit.
- Each move must be `ahead`, `behindBy: 0`, `mergeBase === base`,
  `aheadBy === commits.length`, linear commit chain from base to head, with the
  pinned diff byte count and SHA-256.
- Production: 2 commits, 16 changed files, diff 28,154 bytes,
  SHA-256 `09848f82afe10b2ce76407586d4a57d978c4f47ce17bcfc2a6a053cfdc5367dd`.
- Test: 6 commits, 35 changed files, diff 93,517 bytes, SHA-256
  `2c1a0d788a30d3a4c62c3c8b4ae06f770f8fb1e0ad89910bb1f0c1b8ff87ad8f`.
- The test range must equal the union of the already-audited `3f64f48 ->
  df10aec` move (26 files) and this production move (16 files): overlap 7,
  union 35; every production changed path is in the test range.

### 3.2 Notice file list

The notice says "Files since `df10aec` (full diff)" and lists 16 files. The
audit requires the listed set to equal the production `changedFiles` set
exactly, with no duplicate and no unlisted changed file. It prints categories
beside each pin so "website and documentation" can never hide a free-example,
version or test change.

### 3.3 Protected surfaces and controlled edits

All 18 protected files are present. Their blob pairs must equal the pinned
table:

- 13 unchanged: `src/recovery.mjs`, `src/recovery-store.mjs`,
  `src/recovery-persistence.mjs`, `src/settlement-recovery.mjs`,
  `src/config.mjs`, `src/paid-engine.mjs`, `src/facilitator-client.mjs`,
  `src/inspect.mjs`, and all five `mcp-bridge/*` protected files.
- 5 controlled edits inside protected surfaces: `src/evm-payment.mjs`,
  `src/openapi.mjs`, `src/payment-mode.mjs`, `src/payment-status.mjs`,
  `src/preflight.mjs`.
- 1 controlled shared route file: `src/server.mjs`.

The six controlled files are pinned to exact before/after blobs, and each of
their 12 move patches must be `modified` with exact patch addition/deletion
counts and every added and removed line matching the exact allowlist for that
file and move. Any unlisted line, any removal outside the allowlist or any
missing patch fails closed as `terms_surface`.

`src/routers.mjs` may be `modified` on the test host only, with zero deletions
and exactly the eight previously-audited free-example lines.

### 3.4 Categories

`answers_and_descriptions` (six controlled files), `website_ui`,
`documentation`, `version_metadata`, `free_read_only_example`, `tests`,
`shared_route_file_restricted_additions`, and `terms_surface`. Anything not
explicitly classified - including any protected file outside the five
controlled edits or any unlisted source file - is `terms_surface`. A terms
surface fails `claimHolds`.

Measured production categories (16 files): answers and descriptions 6,
website UI 4, documentation 1, tests 5, terms surface 0.

Measured test categories (35 files): answers and descriptions 6, website UI
10, documentation 5, version metadata 6, free read-only example 1, tests 6,
shared restricted additions 1, terms surface 0.

### 3.5 Vocabulary rules

The audit checks the declared before/after rows:

- Before, cancellation under 60 s: state `can_still_be_paid`, reason `pending`,
  `safeToPayAgain: false`, no transaction named. That state name promises the
  payment can still be collected while the safety flag says not to pay again;
  the audit requires that contradiction to be present in the before row
  (`stateNameContradictsSafetyFlag: true`).
- After, cancellation under 60 s: state `cancelled_not_final`, reason
  `cancelled_not_final`, `safeToPayAgain: false`, transaction named, advice
  says to ask again in a minute and does not say the seller can still collect
  it. The state name must no longer contradict the safety flag.
- After, at or after 60 s: `never_paid` with `safeToPayAgain: true`.
- Recovery: `evm-payment.mjs` still returns `status: "pending"` and only adds
  the `cancellation` transaction field; recovery rules stay unchanged.
- Limits: prices, status codes, the 10-minute window and the 3-replay limit
  stay unchanged; the notice's `statedUnchanged` list must name prices, status
  codes, 10-minute window, 3 replays and recovery rules.
- Preflight: a PASS with a block keeps "passed at this block"; a PASS with no
  block says "No chain block is bound to this answer"; verdicts and reasons
  stay unchanged.
- Frozen packet: `x402-auth-state-v0.2` must match its pinned digest and stay
  unrewritten. This is verify402 `/payment/status` vocabulary; the CoreGuard
  packet already forbids `can_still_be_paid` for a 59-second-old cancellation
  and stays aligned.

## 4. Measured result on `df10aec -> c47dd8f` and `3f64f48 -> c47dd8f`

- Production: `df10aec...` -> `c47dd8f...`; 2 commits, 16 files; 0 terms
  surfaces; notice file list 16/16 exact.
- Test: `3f64f48...` -> `c47dd8f...`; 6 commits, 35 files; 0 terms surfaces;
  union of prior 26-file move and current 16-file move, overlap 7.
- Protected surfaces: 18/18 pinned; 13 byte-identical; 5 controlled edits.
- Controlled edits (6 files, 12 patches): all line-validated.
- `claimHolds: true`, `invariantFailures: []`.

Upstream focused tests at `c47dd8f`: the five changed test files
(`payment-status`, `evm-payment`, `preflight`, `discovery`, `site-mode`) ran
120/120 pass with offline flags; this is separate from the offline audit and is
not a live paid call.

Canonical report: 16,574 bytes, SHA-256
`7ffdffe95f82cca7bdce24078076db2370508b357f4fd8dc6c646b761d8e9144`.
Evidence: 44,198 bytes, SHA-256
`837a09ec47d5c59aa36474639c863453e31464a1944365ffba1f997ff61d30c3`.

Note: `df10aec -> c47dd8f` has 2 commits, not 1. Besides the payment-status
and preflight wording changes in `c47dd8f`, commit `93f0b1e6` changes the LCX
header button (`landing.html`, `site-mode.mjs`, `site.css`) and its test. The
notice lists those files and says "header button and layout"; the audit prints
them under `website_ui` and `tests` beside the pin.

## 5. Negative controls (9/9 focused tests)

Nine tests cover: real evidence pass; frozen packet and blob pins; both pins
and notice list; protected counts and classification; vocabulary rows and
recovery/limit claims; unexpected controlled line, count or shared paid route;
changed non-controlled protected file, missing surface or blob mismatch; pin,
notice list and prior-move composition mismatch; vocabulary, limit, preflight,
frozen digest and rewrite claims; canonical CLI PASS and mutated FAIL exit
codes. Every mutation must turn `claimHolds` false and name its invariant.

## 6. Boundary

Caller-supplied commit, diff and vocabulary evidence only. No network, no
wallet, no signer, no payment, no settlement, no chain read and no re-run of
the paid service. Blob and line checks are an allowlist over the pinned range,
not a formal semantic proof of every behavior. The audit does not verify the
live five-path run, VoiceScapee's outside run, the `handlerRuns` caching
observation or any Base Sepolia transaction. No endorsement, adoption,
partnership or audit claim is made about verify402, its author or any x402
participant. `VERIFIED != SAFE; PASS != SAFE.`

## 7. Reproduce

```text
node packages/x402/repin-vocab-audit.mjs --evidence examples/x402-issue-4293/repin-audit/evidence-df10aec-to-c47dd8f.json
node --test test/integrations/x402-repin-vocab-audit.test.mjs
```

## 8. Files

- Profile: `spec/x402-repin-vocab-audit-v0.1.md` (this file)
- Module/CLI: `packages/x402/repin-vocab-audit.mjs`
- Evidence:
  `examples/x402-issue-4293/repin-audit/evidence-df10aec-to-c47dd8f.json`
- Report:
  `docs/x402-ISSUE-4293-REPIN-VOCAB-AUDIT-c47dd8f-2027-01-02.md`
- Tests: `test/integrations/x402-repin-vocab-audit.test.mjs`
