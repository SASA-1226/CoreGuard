# ACP #340 digest representation rows and refId-chain fixture

Status: discussion artifact for
`agentic-commerce-protocol/agentic-commerce-protocol#340`, written in reply to
the scope/representation notes in comments `8142881671` (Prokura) and
`8153381012` (AgentKoin). It is not an ACP schema change.

The question each digest answers should be visible on the row, without reading
the classifier source. This adds one offline module and one synthetic fixture:

- `examples/acp-evidence-link/digest-basis.mjs` — spec `CG-ACP-340-DIGEST-BASIS/1`
- `examples/acp-evidence-link/run-digest-basis.mjs`
- `examples/acp-evidence-link/fixtures/refid-chain/` — synthetic unsigned
  decision + execution records with a resolving `refId`, and an
  `acp-evidence-links/v1` vector citing the carried bytes
- `test/integrations/acp-340-digest-basis.test.mjs`

## Representation rule

Every digest row names the representation it hashed and prints the byte count
beside the hash:

| Representation | Bytes hashed |
|---|---|
| `exact-wire-bytes` | the bytes actually received, unchanged |
| `jcs-canonical-json` | RFC 8785 JCS of the parsed JSON input |
| `complete-body-after-content-decoding` | bytes after removing the declared `Content-Encoding` (`gzip` / `deflate` / `identity`) |

A row with no representation name returns `representation_missing` and hashes
nothing. An unknown name returns `representation_unsupported` and hashes
nothing. A row read under the wrong representation returns `digest_mismatch`
and names the scope and representation in the result. Nothing is guessed.

## Measured rows — Prokura pack (`e65da76`, unchanged)

| Scope | Representation | Bytes hashed | Digest | Verdict |
|---|---|---|---|---|
| `link:receipt-allow:record_digest` | `exact-wire-bytes` | 4,394 | `sha256:19605dd7…e7549fe` | `match` |
| `link:receipt-allow-compact:record_digest` | `exact-wire-bytes` | 3,306 | `sha256:f01a904b…7788d3` | `digest_mismatch` (cited digest is the pretty file's) |
| `export_proof:receipt-allow:jcs_body` | `jcs-canonical-json` | 3,087 | `sha256:806560aa…a43a0f` | `match` |
| `export_proof:receipt-allow-compact:jcs_body` | `jcs-canonical-json` | 3,087 | `sha256:806560aa…a43a0f` | `match` |
| `link:receipt-allow:record_digest_as_jcs_body` | `jcs-canonical-json` | 3,306 | `sha256:59c8b056…aa1ff9` | `digest_mismatch` |
| `link:receipt-allow:missing_representation` | — | — | — | `representation_missing` |
| `link:receipt-allow:unknown_representation` | `sha256-of-guess` | — | — | `representation_unsupported` |
| `transport:receipt-allow:after_content_decoding` (gzip) | `complete-body-after-content-decoding` | 4,394 | `sha256:19605dd7…e7549fe` | `match` |
| `transport:receipt-allow:exact_wire_bytes_compressed` (gzip) | `exact-wire-bytes` | 1,684 | `sha256:bb573ffc…c6c9537` | `digest_mismatch` |

The two encodings share one JCS body digest (`sha256:806560aa185b369497e63dce28f834fa549d237be6b1e9960e65bc7fa5a43a0f`,
3,087 bytes) while their carried digests differ. The compressed body demonstrates
that `complete-body-after-content-decoding` and `exact-wire-bytes` disagree on
the same received bytes, and the row says which one was asked for.

## Measured rows — synthetic refId chain

`fixtures/refid-chain/chain-export.json` is 2,131 bytes; its carried digest is
`sha256:6f7ec786ad5998abd9c58d975ad23f1342c4830df95fcd00e217ad7a675b0af5`.
The vector's `evidence.record_digest` cites that value; its `receipt_id` is the
internal execution record hash.

| Check | Value | Result |
|---|---|---|
| VAR/1 §8 `resolveNachweisExport` | `receipt_id` → execution → decision | `ok: true`, codes `[]`, decision `dec-acp340-chain-0001`, intent `MATCH` |
| `classifyRecord` | export carries execution `exec-acp340-chain-0001` | `in_scope_resolved`, resolver applicable |
| `link:refid-chain:record_digest` | `exact-wire-bytes`, 2,131 bytes | `match` |
| `link:refid-chain:internal_record_hash_as_record_digest` | `exact-wire-bytes`, 2,131 bytes | `digest_mismatch` (internal hash is a different rule) |
| `link:refid-chain:record_digest_as_jcs_body` | `jcs-canonical-json`, 1,666 bytes | `digest_mismatch` |
| `link:refid-chain:missing_representation` | — | `representation_missing` |
| `refid-chain:execution:internal_record_hash` | `jcs-canonical-json` over the profile field array, 400 bytes | `match`, `sha256:e8234c14…63d433` |
| `refid-chain:decision:internal_record_hash` | `jcs-canonical-json` over the profile field array, 550 bytes | `match`, `sha256:b438f90f…17c5c1` |

The fixture is synthetic and unsigned; no signatures are claimed. Its hashes
recompute with the repository's `CG-PROFILE-NACHWEIS/2` `recordHash`.

`examples/acp-evidence-link/link-scope.mjs` now classifies the execution record
when an export carries one, so a chain export is classified in scope rather
than by whichever record sits first. Decision-only exports (the Prokura pack)
are unchanged.

## Reproduce

```text
node examples/acp-evidence-link/run-link-scope.mjs
node examples/acp-evidence-link/run-digest-basis.mjs
node --test test/integrations/acp-340-digest-basis.test.mjs
```

## Pins

- `digest-basis.mjs` sha256: `8f175ed98820c8d2e71c6a13bae4163d92fda3662f65b3386060ef09e7dd4e18`
- `run-digest-basis.mjs` sha256: `dbf83c7ccae47667c5b206b491e73fa07a1e465623938ec2311e8d3f057f2dd2`
- `chain-export.json` sha256: `6f7ec786ad5998abd9c58d975ad23f1342c4830df95fcd00e217ad7a675b0af5`
- `vector-refid-chain.json` sha256: `b3b858ba0a7eb0120af3c71ca8f4ee8d2108a3cca3d3cfc5ef2617a1fb2916fb`

Boundary: offline consistency only. No network, no clock, no gate, no delivery,
no settlement. `VERIFIED != SAFE`; `PASS != SAFE`.
