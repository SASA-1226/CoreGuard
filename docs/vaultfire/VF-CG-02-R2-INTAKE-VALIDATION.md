# VF-CG-02-R2 received freeze set — validation record

Status: INTAKE VALIDATED AND R2 EVIDENCE FROZEN; EXPECTED-OUTCOME COMPARISON
NOT RUN. The original Model A evaluation remains `NOT_EVALUATED`. R2 is a
separate offline, fictional, review-only experiment. No partnership,
investment, paid pilot, approval or production authority is claimed.

## Received files (raw bytes, hashed before parsing)

Stored byte-for-byte at
`examples/vaultfire-model-a-eval-v1/r2/intake/vaultfire-2027-01-01/`.

| File | Bytes | Raw-byte SHA-256 | Matches stated pin |
|---|---:|---|---|
| `receiver-expectations.json` | 2035 | `sha256:881ef97ce8f63fe8a796b3ef2479ea740c08e214d8bc66c72abac7c555cb4527` | yes |
| `a07-supplement.json` | 605 | `sha256:b2b453b5e130fa36adc693ac54bd94e7b738b9cce37d8639a383fba307a9b966` | yes |
| `r2-run-manifest.json` | 1083 | `sha256:d28756346c00533ec904f4e02b8ea1a8116c428050851d00cb2a91f502809ea1` | yes |
| `signer-contract.json` | 1213 | `sha256:d276be31947b7b6bb36f4eb3aff6b7af28e02a07ade0a8d04bd85d6e6d8e090d` | yes |

The files are not reserialized. The worksheet was generated from these exact
bytes.

## Received signed bundle (raw bytes, hashed before parsing)

Stored byte-for-byte at
`examples/vaultfire-model-a-r2-fixture/incoming/signed-attestations.json`: 26,109
bytes, raw SHA-256
`sha256:b078ea159901f428ea02717ea9a799b9d780df2e1ed639a4f281fa47c0e372ab`.
It contains 33 Ed25519 entries for the pinned issuer and key, strict standard
Base64 signatures, and no expected-outcome keys. All 33 signatures verified
against the pinned public key during the evidence build. A13 has no
attestation entry and no commitment entry, and is evaluated `HOLD` /
`ISSUER_ATTESTATION_MISSING` in the frozen 34-case report.

## Checks completed

- Raw-byte SHA-256 and byte length verified for all four files before JSON
  parsing.
- Receiver, A07 supplement and run manifest validated against the strict R2
  schemas and the `/4` receiver schema.
- Receiver fixture identity and issuer/key set are distinct from the original
  receiver; the R2 consumed replay digest is disjoint from the original
  receiver's consumed list.
- A07 and A07b were recomputed from the receiver and supplement: the A07
  structured replay digest equals the supplement field and the receiver's
  consumed entry; A07b is distinct and not consumed.
- Signer contract matches the receiver's ACTIVE Ed25519 issuer and kid. The
  raw 32-byte public key hashes to
  `sha256:0ad2ca8a9c8d33e9d062b4906ff00411c6cc9e1be2002700f173f64f4e0aca76`.
  `private_key_transfer` is `false`; the stated signer role cannot authorize
  payment, custody, escrow, execution or settlement.
- Upstream revision manifest at commit
  `670c5c9a1eacb851ee0b2377360e47f69fb1ca65` hashes to
  `sha256:681e8f483b316ad5b36fd2e8ce89fa5899b97ae6f116f9e22ce15d4f2a623e61`;
  all 23 manifest-listed files match their raw-byte pins at that commit.
- Baseline manifest pin matches
  `sha256:30a9d2dd525dc593f01ade5a300d1f3572990ea8d1dd49b88c38201f8412ffff`.
  Case mapping pin matches
  `sha256:6167cd0913dba378218247a9d48917f5ef967350f97a24c0adc14ceff721cebb`;
  the mapping contains all 34 unique case IDs.
- Unsigned payload worksheet generated with `pipeline.mjs worksheet` and the
  R2 flags: 33 entries, all `READY`, no `A13` entry, `complete: true`. A13 has
  no attestation entry and no commitment entry; it stays in the 34-case report
  and comparison as the missing-attestation negative case (evaluated `HOLD` /
  `ISSUER_ATTESTATION_MISSING`).
  Worksheet SHA-256:
  `sha256:a377780b85e4065a2b6d56f317dc68f8be445954879b0fb2945732fa99739ecc`.
- Regression test:
  `test/integrations/vaultfire-model-a-eval-v1-r2.test.mjs` checks these
  pins, contract bindings, upstream 23 files and the worksheet digest.

## Acceptance checklist (honest status)

| # | Item | Status |
|---:|---|---|
| 1 | Verify the four raw-byte hashes on the original files | DONE |
| 2 | Run R2 schema validation | DONE |
| 3 | Verify upstream revision manifest and its 23 files | DONE |
| 4 | Re-derive A07 and A07b with CoreGuard code | DONE |
| 5 | Verify replay separation from the original experiment | DONE |
| 6 | Verify issuer, public key and role | DONE |
| 7 | Verify baseline and 34-case mapping | DONE |
| 8 | Create worksheet from 33 READY entries with A13 unsigned (no attestation or commitment entry; stays in the 34-case report and comparison as `HOLD` / `ISSUER_ATTESTATION_MISSING`) | DONE |
| 9 | Compare canonical bytes and SHA-256 with the other side | RECORDED — CoreGuard recomputation and the received handoff agree on the four input pins and payload set digest `sha256:07ff5c57379b5de3ab5f2be391781a8c00ebbf9f96abfe5f4c2155d401c5b330`; Vaultfire's message reports an independent match twice |
| 10 | Receive and verify signatures without transferring the private key | DONE — raw bundle pin matched; 33 Ed25519 signatures verified in the evidence step |
| 11 | Run JavaScript, Python and Go | DONE — 34 cases: 2 `REVIEW_ONLY`, 32 `HOLD`, 0 `NOT_EVALUATED`; parity `javascript+python+go` |
| 12 | Compare the 34 decisions with independent expectations | PENDING — Vaultfire's expected-outcome table has not been supplied and has not been read |
| 13 | Freeze reports and the final result | EVIDENCE FREEZE DONE — report `sha256:593fdcc5620432c0439307912c39764082dcb4be3255098cb5b3ee7e9a81ddab`; final comparison pending step 12 |

Frozen evidence package: `sha256:431a26772c071cc2d3b9139e932304938ade9276c955fa69aa948e08bc152b43`
(93,760 bytes). Freeze manifest:
`sha256:9d26c71715ea8a63bbf9d48aba8e389ae6f0a61b2ffd2151d374f66cbbfc5153`
(4,948 bytes). `verify --rerun` reproduced byte-identical report bytes
(`REPRODUCED: report bytes identical (parity javascript+python+go)`). The run
record status is `FROZEN_AWAITING_EXPECTED_OUTCOMES`; no comparison report
exists. Do not mark step 12 complete until Vaultfire supplies the expected
outcomes and compare actually runs. Any mismatch stops the handoff.
