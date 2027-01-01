# AER-1 Native Record Bridge — independent reproduction bundle

This folder is the package to run from scratch. It uses Node built-ins only: no
CoreGuard account, no service, no network and no import from the repository.

## Contents

- `bundle/pack/` — one native CG-DECIDE/1 decision as exact bytes
  (`native_decision.json`), its detached Ed25519 signature over those bytes,
  the signed AER-1 chain (`offer`, `acceptance`, `execution`, `handover`), the
  scope note and the manifest with SHA-256 and byte length for every pack file.
- `bundle/anchor/trust-anchor.json` — external trust anchor with the pinned
  `issuer` and `executor` keys. It sits outside `bundle/pack/`.
- `bundle/expectations.json` — reviewer sheet: pins, evaluation time and the
  expected outcome.
- `bundle/verify.mjs` — self-contained cold verifier; the same file that built
  this report.
- `report.json` / `report.md` — the recorded run and its exact output values.

## Run the cold verifier

Open a terminal in `bundle/`, then run:

```text
node verify.mjs pack \
  --trust-anchor anchor/trust-anchor.json \
  --trust-anchor-pin sha256:ce832a49abc1cb292eee6d4639f818938f421837af72e09994d792573a54f3dd \
  --expected-manifest-sha256 sha256:defdd4386436264a0cc15f273fbb4ff3ebd6cee1e9aefd464b58c0d856946884 \
  --now 2026-12-29T00:30:00Z
```

Expected exit code `0` and outcome:

```text
OUTCOME: NATIVE RECORD VERIFIED (TRUSTED TIME UNVERIFIED)
```

The run prints `AXES: Binding=VERIFIED, Attribution=VERIFIED, Temporal=UNVERIFIED`,
`TRUSTED TIME: UNVERIFIED` and `REPLAY: NOT_CHECKED` (no consumed-decision set
was supplied in this run). Every check line starts with `[PASS]`.

## What to try to break

- Change one byte in `bundle/pack/native_decision.json`. The manifest check
  fails, and even if you reseal the manifest the signature over the exact byte
  hash fails.
- Edit the decision so it disagrees with the CG-DECIDE/1 table and re-sign it
  with the pinned issuer key. The verifier still fails because it recomputes
  the table from outcome and policy.
- Change a nested argument in `execution.json` and re-sign it. The verifier
  rejects the chain because the full tool-call arguments no longer match the
  native decision.
- Supply a consumed-decision set that names this decision id or nonce. The
  verifier rejects it as a replay.
- Run without a witness and confirm trusted time stays `UNVERIFIED`. Supply a
  witness signed by a pinned key inside the authorization window to reach
  `NATIVE RECORD FULLY VERIFIED`.

## Boundaries

Synthetic inputs and test keys only. No customer data, no payment, no production
authorization service. Signature attribution proves possession of the pinned
key, not who operated it. Trusted time is unverified without an independent
witness; plain timestamps are consistency checks only. Replay checking is a
local claim or verifier-owned set, not distributed consensus. A passing run
proves exact bytes, key possession and one covered chain; it does not prove the
work was correct or the policy was fair. No external audit or endorsement by any
third party is claimed.
