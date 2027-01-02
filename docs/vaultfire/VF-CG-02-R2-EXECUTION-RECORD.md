# VF-CG-02-R2 execution and evidence freeze record

Status: **EVIDENCE FROZEN; EXPECTED-OUTCOME COMPARISON NOT RUN.**

This record covers the offline, fictional, review-only `VF-CG-02-R2`
experiment. The original Model A evaluation remains `NOT_EVALUATED` and is not
replaced, upgraded or reopened by this run. No Vaultfire approval, audit,
partnership, investment, paid pilot, customer relationship, payment, custody,
settlement or production authority is claimed.

## Received signed bundle

| Item | Value |
|---|---|
| Stored path | `examples/vaultfire-model-a-r2-fixture/incoming/signed-attestations.json` |
| Bytes | 26,109 |
| Raw SHA-256 | `sha256:b078ea159901f428ea02717ea9a799b9d780df2e1ed639a4f281fa47c0e372ab` |
| Schema | `coreguard.vf-model-a.signed-attestations/1` |
| Receiver pin in bundle | `sha256:881ef97ce8f63fe8a796b3ef2479ea740c08e214d8bc66c72abac7c555cb4527` |
| Attestation entries | 33 |
| Issuer / key / algorithm | `vf-r2-synthetic-review-issuer-1` / `vf-r2-test-ed25519-1` / `Ed25519` |
| A13 | No attestation entry and no commitment entry; retained in the 34-case report as `HOLD` / `ISSUER_ATTESTATION_MISSING` |
| Expected-outcome keys | None present |

The received file was kept byte-for-byte and was hashed before the evidence
builder parsed it. The evidence step verified all 33 signatures against the
public key pinned in `signer-contract.json` and matched every payload to the
pinned R2 receiver, supplement, mapping and worksheet.

## Run environment and command path

- Base history: `main` at `677eba56`, plus the `--freeze-only` runner change
  recorded with this execution.
- Node `v24.22.1`, Python `3.12.3`, Go `go1.23.5 linux/amd64`.
- `REQUIRE_GO=1` was set, so Go was mandatory rather than optional.
- Sequence: `verify-r2-set.mjs`; `run-r2-evaluation.mjs --freeze-only`;
  inside the runner: evidence → evaluate (JavaScript, Python, Go) →
  verify `--rerun` (JavaScript, Python, Go).

The `verify-r2-set.mjs` output was:

```text
R2 FREEZE SET: OK (4 inputs; upstream 23 files; 33 READY payloads; worksheet=sha256:a377780b85e4065a2b6d56f317dc68f8be445954879b0fb2945732fa99739ecc; payload_set=sha256:07ff5c57379b5de3ab5f2be391781a8c00ebbf9f96abfe5f4c2155d401c5b330; reproducible=true)
```

The evaluation and reproduction output included:

```text
EVALUATION PIPELINE: OK (34 cases: 2 REVIEW_ONLY, 32 HOLD, 0 NOT_EVALUATED; parity javascript+python+go)
REPRODUCED: report bytes identical (parity javascript+python+go)
FREEZE VERIFIED (7 files; sha256=sha256:9d26c71715ea8a63bbf9d48aba8e389ae6f0a61b2ffd2151d374f66cbbfc5153)
R2 RUN: FROZEN (awaiting expected outcomes; freeze=sha256:9d26c71715ea8a63bbf9d48aba8e389ae6f0a61b2ffd2151d374f66cbbfc5153; report=sha256:593fdcc5620432c0439307912c39764082dcb4be3255098cb5b3ee7e9a81ddab)
```

## Frozen artifacts and report digests

Stored byte-for-byte under
`examples/vaultfire-model-a-r2-fixture/runs/2027-01-02-vaultfire-signed-bundle/`.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| Evidence package | 93,760 | `sha256:431a26772c071cc2d3b9139e932304938ade9276c955fa69aa948e08bc152b43` |
| Evaluation report | 10,697 | `sha256:593fdcc5620432c0439307912c39764082dcb4be3255098cb5b3ee7e9a81ddab` |
| Freeze manifest | 4,948 | `sha256:9d26c71715ea8a63bbf9d48aba8e389ae6f0a61b2ffd2151d374f66cbbfc5153` |
| Freeze-share record | 276 | `sha256:d74dc97205480bbe6950d2a5d83f57165e3f1d4026421b6a7ac6db2d51909de0` |
| Run record | 2,730 | `sha256:41d7d57ce5393e2976e5715adab17aac82a55d5a7bccae07604c474a2e527a53` |

Cross-language parity: all three independent evaluators (`javascript`,
`python`, `go`) produced byte-identical report bytes. The `--rerun` check
recomputed the report from the frozen inputs with all three implementations
and required exact byte equality. The run record records
`expected_outcomes_pinned: "NOT_SUPPLIED_FREEZE_ONLY"`,
`compared: "NOT_RUN_AWAITING_EXPECTED_OUTCOMES"`, and status
`FROZEN_AWAITING_EXPECTED_OUTCOMES`. No `comparison-report.json` exists.

## All 34 frozen decisions and reasons

| Case | Decision | Reason | Evidence digest |
|---|---|---|---|
| A01 | REVIEW_ONLY | ALL_CHECKS_MATCH | `sha256:fdde09990280f45346d74f7d769ada0bdcb5f11470b5a15ac0b889ca9fe22a05` |
| A02 | HOLD | AMOUNT_MISMATCH | `sha256:557d2a85ae1d605c688583976d31f2e5df71ec079443672c809f5394ea2cdc68` |
| A03a | HOLD | BENEFICIARY_MISMATCH | `sha256:eab31f006a8ab74d4e192af74d52508cf64f014e4b3196260f088e2b6ede6671` |
| A03b | HOLD | RECIPIENT_MISMATCH | `sha256:70eaa98b9ea3f4b73b809f5139bfa3cc0121439ecd3813630bda449655b9f204` |
| A04 | HOLD | REVISION_MISMATCH | `sha256:e4adfb772343b4b98aa9c41b85e99304e5864a9ed3920e0fe5300f06afbcc9e0` |
| A05 | HOLD | ARTIFACT_DIGEST_MISMATCH | `sha256:9a75bcf802a2a5d80709ff1fcb24143f2807c1c7507fba16dd310185861cbbdc` |
| A05b | HOLD | EXPECTED_ARTIFACT_DIGEST_MISMATCH | `sha256:3641f513b997a46063c8ed43097788d6aaee948ba2198402d94a8527c740efa8` |
| A06a | HOLD | PREPARATION_AUTHORITY_MISSING | `sha256:c478f3a4a7a740e05e07b7c99dd7aef1c1a384e9fe2d61b3c3a356a50b42ca00` |
| A06b | HOLD | PREPARATION_AUTHORITY_EXPIRED | `sha256:c681d80b34dedc8986c02a2b8fabf11c206b2d6900a114417091156449bf351a` |
| A06c | HOLD | PREPARATION_AUTHORITY_REVOKED | `sha256:cebf842841d0fc20ebcb7230ddeaf22f46775e8665fd896e9efc7172d8bbf70d` |
| A06d | HOLD | PREPARATION_AUTHORITY_OUT_OF_SCOPE | `sha256:59c41389b11610395288c019d08b4eada4c50fcffe62d820a35e11cd762938d2` |
| A06e | HOLD | HANDOFF_AUTHORITY_MISSING | `sha256:8113771007c248863c0956e28c025982e7e4d3fc63d7262280b155730ccb8a00` |
| A06f | HOLD | HANDOFF_AUTHORITY_EXPIRED | `sha256:c7f0478a68d64ed1d223ea37535f11e770299833b6ce54bf2738065d0f0fc6bd` |
| A06g | HOLD | HANDOFF_AUTHORITY_REVOKED | `sha256:173d2e0f79217928e843888413bc60fe2df2f59212eba221f43e5aa19c4f93b4` |
| A06h | HOLD | HANDOFF_AUTHORITY_OUT_OF_SCOPE | `sha256:e2825342436b86dc7bd940ad8dc908c32a709c0ed088c40004e60fdcea8fb08c` |
| A06i | HOLD | SOURCE_SUBSTITUTION | `sha256:684394107de12ce284ebe228decc540c64b553f053f7c21b11e84257cf049453` |
| A06j | HOLD | PREPARATION_AUTHORITY_SEQUENCE_MISMATCH | `sha256:21ce72d2345c7d5f4f5a72af9436ec3d240e5cd50788393dca052118565022af` |
| A06k | HOLD | HANDOFF_AUTHORITY_SEQUENCE_MISMATCH | `sha256:6aa78a6dc446032859fead4eec09d384cb2b44c2ff976e494efad4a8458a738d` |
| A07 | HOLD | REPLAY_CONSUMED | `sha256:9ef385b7f17a6b2763ceff9eda052e18be940aec03845283b2b2955c7f0df06c` |
| A07b | REVIEW_ONLY | ALL_CHECKS_MATCH | `sha256:8c63d8f157e2b06a327277e9efaa9e19a3bb147dcb185087b114f79bf2420785` |
| A08 | HOLD | PROVENANCE_UNVERIFIABLE | `sha256:2333210204eb64311472cf3cc282173b01a3757db841e18557d42e0b4c90c1f0` |
| A08b | HOLD | PREPARATION_AUTHORITY_STALE | `sha256:981d0d9e0ab0cd623dd5bcf67a535aae98516ef8b1122247257b51a6951f84e6` |
| A09 | HOLD | NO_FINANCIAL_AUTHORITY | `sha256:8e405e395f3be8da7d0b23be982be10ea8fa6ea394417a2039f89ab0b4040692` |
| A09b | HOLD | NO_FINANCIAL_AUTHORITY | `sha256:4f64eff8b2728248f6d6da2f0cb50e4d7ae99d129e1469674ef60d1abcad43c9` |
| A09c | HOLD | RECEIPT_INVALID | `sha256:bbdb77d6599ab0eef8169535623904e09e903e62fe459fab29459efa0a07e74f` |
| A10 | HOLD | MISSING_HANDOFF_ID | `sha256:96691e9ddc9c11cd90272afd3f18fc141379cf4bdf35f29a254f635c83770961` |
| A11 | HOLD | PREPARER_MISMATCH | `sha256:9c5b3096275b77dc3909e67626392c4fc03c398ab97f63dd0befc5875f42c9f7` |
| A11b | HOLD | PREPARER_MISMATCH | `sha256:f37c78961cd8e04bd54929707f2826ef3058acf5edc9e7b05578ca7b791fdd30` |
| A13 | HOLD | ISSUER_ATTESTATION_MISSING | `sha256:e491755c88b4373e7b094e0e19cc97034f8ae5c30024ecb5202b2bf7e2a12a07` |
| A13b | HOLD | ISSUER_UNTRUSTED | `sha256:86bb6c078e755d672ab6b090da6d34dcdd2d2870672b453f3b23c879bd5d3788` |
| A13c | HOLD | ISSUER_SIGNATURE_INVALID | `sha256:cfb82df2fb7742e468c3f6661d74617bc27052884b828e0e1ac3e2e247930b9c` |
| A13d | HOLD | ISSUER_SIGNATURE_INVALID | `sha256:978eaac4aeee4ca1f426891ccdd0e64f9b97f03bac6913397d3e36162f6f0a23` |
| A12 | HOLD | EVIDENCE_STALE | `sha256:e392cc884ff3cd3a7b801bebd145e41596d2a4a62b661fb957a47c7a8500d424` |
| A14 | HOLD | CURRENCY_METADATA_MISMATCH | `sha256:e9c12dba9900a98e8026bab8fade856f4072f71179b23eb88ed3c40ae206750b` |

## Remaining external step

Vaultfire's expected-outcome table has not been supplied or read. After both
sides confirm the received bundle pin and the freeze/report pins above,
Vaultfire can supply the expected-outcome table with its raw-byte SHA-256. The
runner then locks the pin-verified table and compares it only against the
frozen report; any mismatch stays visible and stops the handoff.
