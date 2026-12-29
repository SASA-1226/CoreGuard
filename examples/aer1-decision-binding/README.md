# AER-1 decision binding — CoreGuard decision record (Milestone 1 reference)

**Status:** synthetic/local reference implementation. **NOT a production authorization service.** The decision is emitted from a fixed synthetic request by `emit.mjs`; nobody types `decision.json` by hand. Step one: unsigned record, pinned in a manifest. Issuer signature is reserved for step two (`issuer_attestation`, outside the canonical bytes).

This package implements the Milestone 1 interface agreed with Brennan Zambo (AER-1 / Zambo):

- `decision.json` — the CoreGuard authorization decision record, emitted as canonical bytes.
- `manifest.json` — lists every file in this package with its raw-byte SHA-256 and byte length; it does not list itself. Its SHA-256 is the external pin.
- `emit.mjs` — the emitter. Reads the fixed synthetic request, writes `decision.json`, then writes `manifest.json`, and prints the decision `output_hash` and the manifest pin.
- `verify_pair.py` — pinned pair verifier, based on Brennan Zambo's `verify_pair.py` (poc pack v2, nine checks) plus the four Milestone 1 changes below. Standard library only.

## Decision record

```json
{
  "schema": "coreguard.authorization-decision/1",
  "kind": "authorization_decision",
  "id": "7d3f5a1e-2b4c-4d5e-8f6a-9b0c1d2e3f40",
  "issuer": "CoreGuard",
  "created_at": "2026-12-29T00:00:00Z",
  "subject": "agent:poc-caller-01",
  "policy": "allow one read only price lookup for BTC; no payment, no write, no other tool",
  "scope": "single named tool call only",
  "tool_call": {"name": "live_price", "arguments": {"symbol": "BTC"}},
  "verdict": "allow"
}
```

- The file on disk is the canonical JSON bytes, no trailing newline. `output_hash` is not stored inside the record; it is `sha256:` + SHA-256 of the file bytes. The pair record and the manifest carry it.
- `created_at` is a fixed synthetic clock (`2026-12-29T00:00:00Z`) for deterministic output; `--created-at <rfc3339>` overrides it. It is not a trusted time.
- `tool_call.arguments` is bound for the full call. Coverage compares the whole canonical `tool_call`, not one symbol.

## Canonical bytes

- RFC 8785 (JCS) for the subset this record uses: strings, booleans, null, arrays, objects, safe integers. Object keys sorted by UTF-16 code units, compact separators, UTF-8, no BOM, no trailing newline, no Unicode normalization; escaping per AER-1 §7.1.
- Integers outside ±9007199254740991 and non-integer numbers are rejected (`emit.mjs` throws).
- Because the file bytes are the canonical bytes, nobody re-serializes the record to check it: hash the bytes on disk.

## Manifest pin

- `manifest.json` (`coreguard.aer1-decision-binding.manifest/1`) has a `files` map: file name → `{"sha256": "sha256:…", "bytes": N}` for every file in this directory except `manifest.json`.
- The pin is `sha256:` + SHA-256 of `manifest.json` raw bytes, delivered out of band (the commit reference or the reviewer message). It is never computed by the verifier and trusted from the same folder.
- One changed byte in `decision.json` breaks its manifest entry before any business check. Re-sealing the manifest changes the pin, so the old pin fails.

## verify_pair.py — Milestone 1 changes

Usage (run the pair pack with the decision record):

```text
python3 examples/aer1-decision-binding/verify_pair.py <pack_dir> --expected-manifest-sha256 <sha256:...>
```

`<pack_dir>` contains `decision.json`, `manifest.json`, `zambo_execution.json` and `pair.json`. The pin is required: without it the verifier prints `FAIL manifest -> MANIFEST_PIN_REQUIRED` and exits 1. A wrong pin exits 1 with `MANIFEST_PIN_MISMATCH`. `--unpinned-synthetic` is a labelled local demo only: it skips the pin comparison, keeps every other check, prints `[DEMO] UNPINNED SYNTHETIC`, and its final line says `UNPINNED SYNTHETIC DEMO — manifest pin not checked; not verification`. Do not use it for review.

Four changes on top of the nine original checks:

1. **External pin and manifest entry.** The pin must equal the SHA-256 of `manifest.json` bytes (`MANIFEST_PIN_MISMATCH` otherwise; `MANIFEST_SELF_LISTED` if the manifest lists itself). The raw `decision.json` bytes must match their manifest entry, SHA-256 and byte length (`DECISION_MANIFEST_MISMATCH` otherwise). These fail before any business check.
2. **Decision hash.** The recomputed hash of `decision.json` canonical bytes must equal the value the pair commits to in both inputs and outputs (the original v2 check 1, kept).
3. **Full coverage.** The pair's committed `inputs.tool_call` must equal the decision `tool_call` (name and all arguments). The execution tool name must match. Every argument the decision names must equal the value in the execution receipt request (`provenance.request`). Extra execution routing fields (for example a hosted receipt's `upstream_url`) are listed in the check detail as not authorized by the decision; they do not broaden it.
4. **Maker attribution (separate result).** Ed25519 signature over the 32-octet digest of the five-member commitment in `draft-zambo-aer1-attribution-profile-01` §4–§5.1 (`profile`, `receipt_id`, `output_hash`, `caller_scope`, `key_thumbprint`), with the RFC 7638 key thumbprint recomputed from the carried JWK. Printed as `[PASS]`, `[FAIL]` or `[NOT CHECKED]` beside the pair verdict; it does not repair or stain the pair verdict. Ed25519 verification is implemented in pure Python (RFC 8032), no dependency.

## Rebuild and test

```text
node examples/aer1-decision-binding/emit.mjs
node --test test/integrations/aer1-decision-binding.test.mjs
```

`emit.mjs` accepts `--out-dir <dir>` and `--created-at <rfc3339>`. Run it again after editing any package file so the manifest and pin stay current; the test checks that the committed manifest matches every file.

## What this proves and what it does not

- **Proved (synthetic/local):** a decision record emitted by the pipeline can be pinned by an external manifest hash, its bytes are its canonical bytes, and a pair record can bind it by `{id, output_hash}` to an execution receipt; edits to the decision, the pair, or the receipt are caught; the maker attestation is checked separately.
- **Not built / not claimed:** production authorization service, trusted time, expiry, replay consumption, issuer signature over the decision (`issuer_attestation` is reserved for step two), production key custody, independent security audit, any payment or financial authority. `verdict: allow` here is a review-eligibility decision for one read-only call, never payment authority.
