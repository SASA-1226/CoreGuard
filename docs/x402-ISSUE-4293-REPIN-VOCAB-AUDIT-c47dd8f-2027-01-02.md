# x402 issue #4293 - verify402 vocabulary re-pin audit: df10aec -> c47dd8f

**Target:** [x402-foundation/x402#4293](https://github.com/x402-foundation/x402/issues/4293)
**Notice:** [a32116150-ctrl comment 8269280195](https://github.com/x402-foundation/x402/issues/4293#issuecomment-8269280195) (2027-01-01T00:40:54Z)
**Deploy notice:** [a32116150-ctrl comment 8269733390](https://github.com/x402-foundation/x402/issues/4293#issuecomment-8269733390) (2027-01-01T01:06:46Z)
**Date:** 2027-01-02
**Status:** measured, offline, reproducible audit packet `CG-X402-REPIN/2`
**Boundary:** caller-supplied commit, diff and vocabulary evidence only. No
network, no wallet, no signing, no payment, no settlement, no chain read and no
paid run. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. Result in one table

| Check | Production | Test |
|---|---|---|
| Pin before | `df10aecc65c825660c44af7096bf4eb298ac0ac7` | `3f64f4805647fab046e9efd90601b51564438e09` |
| Pin after | `c47dd8f5bf4e6d6d73de42b6e9f77675cb0f38ce` | `c47dd8f5bf4e6d6d73de42b6e9f77675cb0f38ce` |
| Moved | yes | yes |
| Commits / files | 2 / 16 | 6 / 35 |
| Terms-surface files | 0 | 0 |
| Pins named separately | yes | yes |
| Categories beside pin | 6 answers/descriptions, 4 website, 1 docs, 5 tests | 6 answers/descriptions, 10 website, 5 docs, 6 version, 1 free example, 6 tests, 1 shared restricted |
| Protected rule modules | 13 byte-identical, 5 controlled edits | same 13 byte-identical, same 5 controlled edits |
| Notice "full diff" file list | 16/16 exact | test range is prior 26-file move + this 16-file move, overlap 7, union 35 |
| Audit verdict | `claimHolds: true`, `invariantFailures: []` | same packet |

The test-host pin moved from `3f64f48`, not from `df10aec`. Its range therefore
crosses both the already-audited `3f64f48 -> df10aec` move (26 files, 18/18
protected surfaces byte-identical) and this `df10aec -> c47dd8f` move (16
files). The audit records that union explicitly: 26 + 16 - 7 overlap = 35.

## 2. What changed between df10aec and c47dd8f

Two linear commits:

1. `93f0b1e6...` - "LCX Liberty DEX button: full name, logo at 24px, header
   fits every laptop width; the test pins the whole LCX block". Changes the LCX
   header button on the website (`src/landing.html`, `src/site-mode.mjs`,
   `src/site/assets/site.css`) and pins it in `test/site-mode.test.mjs`.
2. `c47dd8f5...` - "Payment status: a cancellation under 60 seconds old is
   cancelled_not_final, with its transaction; a PASS without a block no longer
   names one".

The notice's line "Files since `df10aec` (full diff)" lists all 16 files that
actually changed across those two commits, and the audit compares the list to
the diff as a set: exact match. It also prints categories beside the pin so
the LCX button commit is visible as `website_ui` (3) and `tests` (1), not
folded into the paid-vocabulary edit.

Six files are controlled edits (12 patches across both move ranges, every
added/removed line checked against an exact allowlist, every blob pinned):

| File | Protected | + | - | What the allowed edit does |
|---|---|---:|---:|---|
| `src/evm-payment.mjs` | yes | 6 | 2 | Pending-cancellation return adds `cancellation: log.transactionHash ?? null`; `status` stays `"pending"` so recovery still holds the key |
| `src/payment-status.mjs` | yes | 12 | 6 | Adds the fourth state `cancelled_not_final`, its reason, transaction and advice; `safeToPayAgain` stays `status === "never_paid"` |
| `src/preflight.mjs` | yes | 6 | 4 | PASS summary takes `atBlock`; no-block PASS no longer says "at this block"; NOTE reworded; verdict/reason logic untouched |
| `src/openapi.mjs` | yes | 2 | 2 | Summary and guidance list `cancelled_not_final` |
| `src/payment-mode.mjs` | yes | 2 | 2 | `llms` text lists `cancelled_not_final` |
| `src/server.mjs` | shared | 2 | 2 | `/payment/status` 402 description and `/info` note wording only (test range also carries the 12 already-audited LCX route lines) |

The other 13 protected files are byte-identical at all three pins:

`src/recovery.mjs`, `src/recovery-store.mjs`, `src/recovery-persistence.mjs`,
`src/settlement-recovery.mjs`, `src/config.mjs`, `src/paid-engine.mjs`,
`src/facilitator-client.mjs`, `src/inspect.mjs`, and all five protected
`mcp-bridge/*` files. Their blob pairs are embedded in the evidence and
checked against a pinned table; a single changed byte fails closed.

## 3. The contradiction the rename fixes

The audit records both vocabulary rows rather than only the new one:

| Cancellation age | Before (`df10aec`) | After (`c47dd8f`) |
|---|---|---|
| Under 60 s of chain time | state `can_still_be_paid`, reason `pending`, `safeToPayAgain: false`, transaction not named | state `cancelled_not_final`, reason `cancelled_not_final`, `safeToPayAgain: false`, cancellation transaction named, advice says ask again in a minute |
| At or after 60 s | `never_paid`, `safeToPayAgain: true` | `never_paid`, `safeToPayAgain: true` (unchanged) |

Before, a caller reading only the state name sees "can still be paid" beside
`safeToPayAgain: false` - two answers in one response. After, the state name
itself is the hold: cancelled, not paid, not safe to pay again yet. The audit
computes `stateNameContradictsSafetyFlag` as `true` for the before row and
`false` for the after row; it fails if either value flips.

Recovery holds: `evm-payment.mjs` still returns `status: "pending"` for a
cancellation under 60 s and only adds the `cancellation` field. Prices, status
codes, the 10-minute window, the 3-replay limit and recovery rules are
unchanged in the diff and named in the notice's unchanged list. Preflight
verdicts and reasons are untouched; a PASS with a block keeps "passed at this
block", and a PASS that read no block says "No chain block is bound to this
answer".

The CoreGuard frozen packet `x402-auth-state-v0.2` (77,496 bytes, SHA-256
`6aac0e01...6d17`) is not rewritten. It already encodes the same rule for a
59-second-old cancellation: observation-pending hold, `canStillBePaid: false`,
never `can_still_be_paid`. The verify402 rename moves its own paid
`/payment/status` vocabulary into line with that rule; it does not change the
CoreGuard packet. Freezing the new verify402 state in the outside tester's
expectations is still a separate re-pin step before any paid call.

## 4. Limits printed beside the pin

The re-pin notice states: prices, status codes, the 10-minute window, the
3-replay limit and recovery rules do not change. The audit checks the changed
lines rather than taking the sentence on trust:

- `src/config.mjs` is byte-identical; the controlled diffs contain no price or
  status-code edit;
- `src/recovery.mjs`, `src/recovery-store.mjs`, `src/recovery-persistence.mjs`
  and `src/settlement-recovery.mjs` are byte-identical;
- the only `server.mjs` edits are two description strings;
- `payment-status.mjs` keeps `safeToPayAgain: status === "never_paid"` and
  changes only the state mapping, the new state's advice and comments.

Not verified by this packet: the live five-path run on
`testnet.vex402.online`, VoiceScapee's outside run, the `handlerRuns: 0`
cache-hit observation, or any Base Sepolia settlement. Those are separate
evidence rows; this packet audits the commit move only.

## 5. Relation to the January gate

- **categories beside the pin**: production and test category counts print
  separately, with the exact file list audited against the notice.
- **rename re-pins before live**: evidence records both bases and both new pins
  ending on `c47dd8f`; the notice itself is the before-paid-call re-pin notice.
- **state name never contradicts its safety flag**: computed before/after, with
  a negative control for a regression to `can_still_be_paid` beside
  `safeToPayAgain: false`.
- **both hosts named separately**: production and test keep separate before/after
  pins even while they share the same head.
- **disagreements published beside matches**: one precision is published here:
  `df10aec -> c47dd8f` is two commits, not one; `93f0b1e6` changes the LCX
  header button and its test. The notice lists those files and says "header
  button and layout", and the category table makes the split explicit.

## 6. Reproduce

```text
node packages/x402/repin-vocab-audit.mjs --evidence examples/x402-issue-4293/repin-audit/evidence-df10aec-to-c47dd8f.json
node --test test/integrations/x402-repin-vocab-audit.test.mjs
```

Measured canonical report: 16,574 bytes, SHA-256
`7ffdffe95f82cca7bdce24078076db2370508b357f4fd8dc6c646b761d8e9144`.
Evidence file: 44,198 bytes, SHA-256
`837a09ec47d5c59aa36474639c863453e31464a1944365ffba1f997ff61d30c3`.
Focused tests: 9/9 pass, including negative controls for unexpected controlled
patch lines, a paid route added to `server.mjs`, a paid route added to
`routers.mjs`, a changed non-controlled protected file, omitted protected
surface, blob mismatch, wrong notice file list, wrong pins, broken prior-move
union, vocabulary regression, false limit claim, preflight wording regression,
frozen digest mismatch and frozen packet rewrite. Full `npm test` was not run
for this packet.

Upstream check at `c47dd8f` (separate from the offline audit): cloned
`a32116150-ctrl/verify402`, installed dependencies with
`npm ci --ignore-scripts`, and ran the five changed test files with
`TEST_OFFLINE=1 TESTNET_DEMO_ENABLED=1 VERIFY402_LICENSE_BYPASS=1 node --test
test/payment-status.test.mjs test/evm-payment.test.mjs test/preflight.test.mjs
test/discovery.test.mjs test/site-mode.test.mjs`. Result: 3627 tests, 120 pass,
0 fail. That is an offline test run on the pinned commit, not a live paid call
and not a re-run of the five-path deployment.

## 7. Boundary

Caller-supplied commit, diff and vocabulary evidence only. No network, no
wallet, no signer, no payment, no settlement, no chain read and no re-run of
the paid service. Blob equality proves the protected files are byte-identical;
the exact line allowlist constrains the controlled edits; this is not a formal
semantic proof of every behavior and not a live-run grade. No endorsement,
adoption, partnership or independent audit of verify402, its author, or any
x402 #4293 participant is claimed. `VERIFIED != SAFE; PASS != SAFE`.
