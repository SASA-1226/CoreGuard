# AIGov issue #392 - missing-manifest reproduction and bounded mutation matrix

**Target:** [AIGovDev/aigov-core#392](https://github.com/AIGovDev/aigov-core/issues/392)
**Pinned revision:** `a088a33dbfdc5c4125a034b6b35bd9bee056486d` (staging, clean working tree)
**Date:** 2026-12-28
**Status:** independent offline reproduction plus 22 deterministic ZIP mutations; no AIGov source edits
**Boundary:** public synthetic demo bundle and public demo trust store only. No customer data, no new keys, no network service, no wider completeness or physical-effect claim. Observed behavior is recorded even where it suggests hardening work. `VERIFIED != SAFE`; `PASS != SAFE`.

## Assigned case: readable ZIP missing its manifest

MonikaDvorackova's [comment 8131068486](https://github.com/AIGovDev/aigov-core/issues/392#issuecomment-8131068486) asked for one small case: copy the public demo ZIP, omit only `manifest.json`, and compare it with the intact archive using the real Rust offline verifier.

Method used here:

- Intact: `examples/signed-audit-export-bundle/demo.valid.zip`, 3,712 bytes, sha256 `bd730afc2b30a5e5636c45dd6e96f81e13b0281f625b17a51b7900ae54b8d4bf`.
- Missing manifest: rebuilt from the same four entries with only `manifest.json` removed; every surviving entry keeps its exact bytes; 3 entries, 2,188 uncompressed bytes. Deterministic ZIP sha256 `0e52700aacb39efc9e987ea30127b18901d402bcf1047093b7702b278429dca2`.
- Verifier binary: `rust/target/debug/verify_audit_export_bundle_once`, sha256 `1764ddf8bc59a06b9513851c976fb95966e5a16f703f0123727f7d4cca0c97b4`.
- Trust: `examples/signed-audit-export-bundle/trust-demo.json`, sha256 `432ef528dce929af045a8e659307f55169b2a996b1a11f57370a60f7865bce8c`, passed only through `AIGOV_POLICY_TRUST_ED25519_JSON`.

Commands:

    export AIGOV_POLICY_TRUST_ED25519_JSON="$(cat examples/signed-audit-export-bundle/trust-demo.json)"
    rust/target/debug/verify_audit_export_bundle_once --json examples/signed-audit-export-bundle/demo.valid.zip
    rust/target/debug/verify_audit_export_bundle_once --json /tmp/missing-manifest.zip

Intact: exit `0`, `overall_status: "success"`; all checks true; `failures: []`; `run_id: "demo-signed-export"`; `bundle_schema_version: "aigov.audit_export_bundle.v1"`; `signature_issuer_id: "aigov-export-signer"`.

Missing manifest: exit `1`, `overall_status: "incomplete_manifest"`; exact JSON:

```json
{
  "all_evidence_references_resolve": false,
  "all_manifest_hashes_match": false,
  "canonical_bundle_digest_verified": false,
  "failures": [
    {
      "code": "manifest_missing",
      "message": "missing required file manifest.json",
      "stage": "manifest"
    }
  ],
  "manifest_complete": false,
  "overall_status": "incomplete_manifest",
  "replay_validation_passed": false,
  "schema_version_supported": false,
  "signature_verified": false,
  "unsigned_dependency_detected": false
}
```

`run_id`, `bundle_schema_version`, and `signature_issuer_id` are absent. This matches the stated hypothesis and the independent replication already posted by zambodotdev: removing only the manifest stops at the manifest stage with `manifest_missing` before any digest or signature check can pass. No crash, unreadable ZIP, or timeout occurred.

Environment: Ubuntu 24.04.5 LTS, Linux 4.19.0-gvisor x86_64, Python 3.12.3, rustc 1.101.0 (4fe83d837 2026-12-22), cargo 1.101.0 (6b5fa4792 2026-12-16), OpenSSL 3.0.13. Build command: `cargo build --locked --manifest-path rust/Cargo.toml --bin verify_audit_export_bundle_once`. The host had no system `libssl-dev` headers, so the build used Ubuntu `libssl-dev` 3.0.13-0ubuntu3.18 headers extracted under `/tmp/openssl-dev` through `OPENSSL_DIR`, `OPENSSL_LIB_DIR`, `OPENSSL_INCLUDE_DIR`, and `PKG_CONFIG_PATH`; the pinned `Cargo.lock` was unchanged.

## 22-case deterministic mutation matrix

Harness: `examples/aigov-issue-392/run_verifier_mutations.py` (standard library only; deterministic ZIP timestamps, order, entry data, and compression). Published results: `examples/aigov-issue-392/mutation-results.json` (22 cases, all matched the pinned expectations, sentinel never echoed). The runner exits non-zero if any case changes from its pinned expected outcome.

| Case | Exit | Overall status | Failure code(s) |
|---|---:|---|---|
| `intact` | 0 | `success` | none |
| `missing_manifest` | 1 | `incomplete_manifest` | `manifest_missing` (stage `manifest`) |
| `manifest_invalid_json` | 1 | `signature_invalid` | `manifest_parse_error` |
| `manifest_empty` | 1 | `signature_invalid` | `manifest_parse_error` |
| `manifest_json_array` | 1 | `signature_invalid` | `manifest_parse_error` |
| `manifest_missing_run_id` | 1 | `signature_invalid` | `manifest_parse_error` |
| `manifest_wrong_schema_version` | 1 | `unsupported_schema_version` | `unsupported_bundle_schema`, `canonical_bundle_digest_mismatch` |
| `duplicate_manifest_invalid_last` | 1 | `signature_invalid` | `manifest_parse_error` |
| `traversal_manifest` | 1 | `incomplete_manifest` | `manifest_missing` |
| `zip_truncated` | 1 | `signature_invalid` | `zip_invalid` (stage `bundle`) |
| `zip_not_a_zip` | 1 | `signature_invalid` | `zip_invalid` (stage `bundle`) |
| `manifest_unknown_field` | 0 | `success` | none |
| `manifest_nested_100` | 0 | `success` | none |
| `manifest_nested_100000` | 0 | `success` | none |
| `manifest_1mb_unknown_field` | 0 | `success` | none |
| `duplicate_manifest_valid_last` | 0 | `success` | none |
| `dotslash_manifest` | 0 | `success` | none |
| `extra_unlisted_file` | 0 | `success` | none |
| `extra_8mb_unlisted_entry` | 0 | `success` | none |
| `extra_1000_unlisted_entries` | 0 | `success` | none |
| `manifest_secret_sentinel_unknown_field` | 0 | `success` | none; sentinel echoed `false` |
| `manifest_secret_sentinel_in_invalid_json` | 1 | `signature_invalid` | `manifest_parse_error`; sentinel echoed `false` |

## What the matrix shows

### 1. Assigned missing-manifest path is clean

No crash, no unreadable ZIP, no timeout; `manifest_missing` at stage `manifest`; no success claim. The intact control is clean. The boundary is as claimed.

### 2. Bounded resource use is not enforced by this verifier yet

Source read at `rust/src/audit_export_bundle.rs`: `read_zip_entries` iterates every archive entry and calls `read_to_end` into a `Vec<u8>` kept in a `BTreeMap`; `parse_manifest_bytes` calls `serde_json::from_slice` on the manifest bytes. No explicit cap was found on archive bytes, entry count, per-entry or total uncompressed bytes, manifest bytes, or JSON nesting depth.

Observed within the small safe matrix:

- `extra_8mb_unlisted_entry`: a 9,958-byte ZIP carrying an extra unlisted entry of 8,388,608 uncompressed zero bytes was read and accepted as `success` in about 130 ms observed; the bundle result stayed `success` and the extra entry was ignored.
- `extra_1000_unlisted_entries`: a 108,489-byte ZIP with 1,000 extra entries (1,004 entries total) was accepted as `success` in about 33 ms observed.
- `manifest_1mb_unknown_field`: 1,051,838 uncompressed manifest bytes with a 1 MiB ignored field was accepted as `success`.
- `manifest_nested_100000`: a 1,987-byte ZIP with a 100,000-deep nested JSON array in an ignored manifest field was accepted as `success`; no rejection and no crash observed in the 10-second budget.

These are observations, not a denial-of-service proof. They show where a size/depth-bounded decoder would need to land before issue #392's "enforce bounded resource use" criterion is backed by tests. Suggested hard limits to define and test: max archive bytes, max entry count, max per-entry and total uncompressed bytes, max manifest bytes, max JSON nesting depth, and rejection of duplicate and unlisted entries (or explicit allowance printed).

### 3. Manifest parsing ignores unknown fields and ZIP handling is last-entry-wins

- `manifest_unknown_field`, `manifest_1mb_unknown_field`, and `manifest_nested_100000` all verify as `success`: unknown manifest fields are ignored by serde's default struct decoding and are not part of the digest or signature claim. The bundle still verifies, but the manifest can carry unbounded unauthenticated padding.
- `duplicate_manifest_valid_last`: two `manifest.json` entries where the valid one is last verify as `success`; `duplicate_manifest_invalid_last` fails `manifest_parse_error`. `read_zip_entries` inserts into a `BTreeMap`, so a later duplicate overwrites an earlier one. A ZIP parser that keeps the first entry could disagree with this verifier on the same archive. Duplicate entry names should be rejected or explicitly defined.
- `dotslash_manifest` (`./manifest.json`) verifies as `success` because `normalize_zip_path` strips leading `./`; `traversal_manifest` (`../manifest.json`) does not match and returns `manifest_missing`. Path normalization is visible and should be documented or constrained.
- Extra unlisted entries are accepted. If a bundle is expected to contain only manifest-listed files, this is a gap; if extras are allowed, the packet should say so and bound them.

### 4. Failure-status mapping records two non-obvious outcomes

`manifest_parse_error` and `zip_invalid` both return `overall_status: "signature_invalid"` because `derive_overall_status` falls through to `!signature_verified` after those codes. The specific failure code and stage are correct and distinct. This is recorded as an observed failure-mode mapping, not a success.

### 5. Secret sentinel is not echoed

Two cases put a public sentinel string in an unknown manifest field and in malformed manifest JSON. Neither stdout nor stderr included the sentinel; JSON diagnostics reported only stage, code, message, line/column, and schema values. No stack trace or raw manifest body was printed. This supports the "keep security-sensitive values out of logs and returned diagnostics" criterion for these paths.

### 6. Tenant isolation is not applicable to this binary

`verify_audit_export_bundle_once` takes one local ZIP path and one trust store from the environment; it has no tenant selector, routing, session, or shared service state. Tenant-isolation claims should be tested on the service boundary, not attributed to this offline binary.

## Operational assumptions and recovery limits

- Offline, single-bundle, deterministic path; no network call, no wallet, no new keys.
- Inputs: one ZIP file path plus `AIGOV_POLICY_TRUST_ED25519_JSON` carrying the public demo trust store.
- Exit codes: `0` only for `overall_status: "success"`; `1` for any non-success verification result or read/trust error; `2` for missing CLI path.
- No partial recovery: a malformed bundle returns a failure and exit `1`; the verifier writes JSON to stdout and nothing to stderr on these cases.
- The current verifier has no observed cap on ZIP/entries/decompressed bytes/manifest bytes/JSON depth; until caps exist, callers should enforce file size and process time/memory limits at the service boundary.
- No regression PR was opened; this report and the harness are the independent reproduction evidence. If a staging PR is wanted, the harness cases above are ready to map into the existing `benchmarks/offline-verifier-challenge` style.

## Reproduce

    python3 examples/aigov-issue-392/run_verifier_mutations.py \
      --verifier /tmp/aigov-core/rust/target/debug/verify_audit_export_bundle_once \
      --fixture /tmp/aigov-core/examples/signed-audit-export-bundle/demo.valid.zip \
      --trust /tmp/aigov-core/examples/signed-audit-export-bundle/trust-demo.json \
      --out examples/aigov-issue-392/mutation-results.json

    node --test test/integrations/aigov-issue-392-results.test.mjs

Offline only. `VERIFIED != SAFE`; `PASS != SAFE`.
