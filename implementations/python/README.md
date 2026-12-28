# nachweis/v1 — Python implementation

A second-language port of the resolver in `packages/agent-commerce/profiles/nachweis-v1.mjs`: record hash, intent hash, and `receipt_id` resolution with the same refusal codes.

    python3 implementations/python/nachweis_v1.py
    python3 -m unittest discover -s implementations/python -p "test_*.py"

Both read `test/fixtures/nachweis/demo-allow-reduced.json` (Apache-2.0, from `prokura-network/prokura-verify`). The CLI prints one `MATCH`/`DIFFER` line per record and the resolution for the execution receipt; `--json` prints the same data as a machine-readable object, and `--set amount=12.01` applies the edited-amount case.

`test/integrations/nachweis-python-parity.test.mjs` runs both implementations and compares them on the fixture, including the codes for the edited amount. The Python side has no dependencies outside the standard library.

## x402 second harnesses

- `x402_idempotency.py` is the Python leg of CG-X402-IDEM/1; it reads the shared
  `test/fixtures/x402/idempotency-matrix.json` with `scripts/x402-matrix-run.mjs`.
- `x402_offer_race.py` ports the CG-X402-OFFER-RACE/1 A10a/A10b battery, and
  `x402_offer_race_sync.py` / `x402_offer_race_prereg.py` mirror the Node sync
  and prereg links on the same frozen `spec/x402-identical-offer-v0.1.json`
  packet (byte-identical reports and cross-verifying seals).
- `x402_settlement_outcome_v06.py` ports the x402-settlement-outcome-v0.6
  rules for the x402 #4253 comparability ladder; it reads the frozen
  `spec/x402-settlement-outcome-v0.6.json` and
  `test/fixtures/x402/outcome-v0.6-precedence.json` and must print the same
  bytes as `scripts/x402-outcome-v0.6-matrix.mjs` (22 vector cases, 20
  precedence cases, 7 invariants).
- `x402_wallet_send_hold.py` is the Python leg of CG-X402-WALLET-SEND/1, the
  buyer-wallet send hold/release grader for x402 #4253; it reads the frozen
  `spec/x402-wallet-send-hold-v0.1.json` and must print the same bytes as
  `packages/x402/wallet-send-hold.mjs` (28 vectors).
- `x402_replay_key.py` is the Python leg of CG-X402-REPLAY-KEY/1, the caller
  request_key refusal and seller payment-identifier replay grader for x402
  #4198; it reads the frozen `spec/x402-replay-key-v0.1.json` and must print
  the same bytes as `packages/x402/replay-key.mjs` (34 vectors).
- `x402_replay_key_v02.py` is the Python leg of CG-X402-REPLAY-KEY/2, the
  fingerprint split (signed bytes, terms+route, terms+route+payer,
  terms+route+payer+body) and bcn-pay audit-event reader for x402 #4198; it
  reads the frozen `spec/x402-replay-key-v0.2.json` and must print the same
  bytes as `packages/x402/replay-key-v02.mjs` (36 vectors).
- `x402_replay_key_v03.py` is the Python leg of CG-X402-REPLAY-KEY/3, the
  corrected bcn-pay pending mapping (key stored on pending, only refused
  without it, invoice rule covers pending/sending/sent, lazy expiry, owner CLI
  decisions) and the published audit hash-chain verifier for x402 #4198; it
  reads the frozen `spec/x402-replay-key-v0.3.json` and must print the same
  bytes as `packages/x402/replay-key-v03.mjs` (63 vectors).

## What this establishes, and what it does not

- It establishes that the record layout is not tied to one language's JSON or hashing behaviour: two independent runtime stacks re-derive the same seven ids and the same drift codes from the committed bytes.
- It is a **port**, not an independent implementation and not an audit. The same author wrote both, so a shared misreading of the upstream layout would still produce matching output. The cross-check against the public reference fixture is what guards against that, not the second language.
- Canonical encoding follows `@coreguard/canonical`, which is narrower than RFC 8785: integers only, object keys sorted by UTF-16 code units, strings starting with `0x` lowercased. A record carrying a non-integer number is rejected rather than encoded.
- It does not verify signatures, the mandate credential, revocation or any server key, and it makes no network call. `VERIFIED != SAFE`.
