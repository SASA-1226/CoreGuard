# ACP #340 Prokura interop cross-check

Independent CoreGuard check of the Prokura `evidence_links` fixture pack:
[prokura-network/prokura-verify PR #41](https://github.com/prokura-network/prokura-verify/pull/41),
merged at commit `e65da76`, path `fixtures/interop/acp-340-evidence-links`.

The pack is vendored byte-exact under
`examples/acp-evidence-link/fixtures/prokura-acp-340-evidence-links/` with
`SOURCE.json` pinning every file SHA-256 and the upstream commit. Apache-2.0
attribution is in that directory's README. The receipts are synthetic,
signed with throwaway keys, and are not issued by Prokura.

Reproduce (offline, no install beyond the repo):

```text
node examples/acp-evidence-link/run-prokura-interop.mjs
node --test test/integrations/acp-340-prokura-interop.test.mjs
```

## What CoreGuard recomputes independently

`examples/acp-evidence-link/prokura-interop.mjs` does not import or run
`prokura-verify`. It recomputes from the carried bytes:

- `evidence.record_digest` = SHA-256 over the exact carried record octets;
- `evidence.terms_digest` = SHA-256 over the sealed terms octets;
- nachweis/v1 record hash (`CG-PROFILE-NACHWEIS/2` `recordHash`) and intent
  hash (`intentHash`);
- Ed25519 record signature over the raw 32-byte record hash;
- agent signature over JCS(intent without `agentSignature`) under the agent
  did:key;
- export proof over JCS(export without `proof`) under the server did:key;
- settled amount and asset against the approved terms;
- deal id consistency and order presence or refusal;
- agreement with every `verify-*.json` report in the pack.

## Measured results

All five vectors and all four receipt reports match the pack's own reports.

| Vector | Carried record digest | Internal record hash | CoreGuard result |
|---|---|---|---|
| allow-settled | `sha256:19605dd7...e7549fe` | `b32b8cca...9af7f0f` | `verified`, link MATCH, settled line MATCH |
| refused-complete | `sha256:27b7f8c5...1be70d0e` | `07c607bb...ca9b1e1` | `verified`, deny, order ABSENT, link MATCH |
| reserialized-mismatch | `sha256:f01a904b...7788d3` | `b32b8cca...9af7f0f` | `not_verified`, recordDigest FAIL, nachweis OK |
| settled-amount-mismatch | `sha256:9d304739...807ea66` | `d024002f...1ddfde2` | `not_verified`, both digests OK, settled line MISMATCH (3600 vs 2400 minor units) |
| tampered-record-digest | `sha256:19605dd7...e7549fe` | `b32b8cca...9af7f0f` | `not_verified`, recordDigest FAIL, nachweis OK |

Terms digest for every vector: `sha256:485bff61...2120b83`.

The allow receipt is pretty-printed at 4394 bytes; its compact re-serialization
is 3306 bytes. Both recompute to the same internal record hash
`b32b8cca37654480060e9be8f502a91c6d7a6fc7c64c192359101e1a99af7f0f` and both
verify all three signatures, while the carried-octet digest changes. That is
the exact separation `evidence.record_digest` is meant to make visible.

## Scope note: VAR/1 receipt_id resolver

The pack's receipts are self-contained signed decision records: `kind: "pay"`,
`decision: "allow"` or `"deny"`, `refId: null`. CoreGuard's existing
`resolveNachweisExport` implements the VAR/1 `receipt_id` resolver (format
section 8), which expects an execution record with a `refId` decision chain.
Fed one of these files it reports `UNEXPECTED_KIND` and `REF_MISSING`, even
though the record hash, intent hash, record signature, agent signature and
export proof all verify. `evidence.record_digest` does not depend on that
resolver; the cross-check verifies the decision record directly and reports
the resolver code beside the result instead of hiding it.

## Named digest representations and refId-chain rows

A follow-up adds `CG-ACP-340-DIGEST-BASIS/1`: every digest row names the
representation it hashed (`exact-wire-bytes`, `jcs-canonical-json`,
`complete-body-after-content-decoding`), prints the byte count beside the hash,
and returns `representation_missing` instead of guessing when the name is
absent. It also carries a synthetic unsigned `refId`-chain fixture that the
VAR/1 §8 resolver and the link-scope classifier both resolve in scope. See
`docs/ACP-340-DIGEST-BASIS-ROWS.md` and
`examples/acp-evidence-link/run-digest-basis.mjs`.

Boundary: offline consistency only. No network, no clock, no gate decision,
no delivery, no settlement. `VERIFIED != SAFE`; `PASS != SAFE`.
