# Final reply to Vaultfire — Model A v0.7 (ready to send)

**Status:** Ready-to-send founder reply. This is a CoreGuard-side statement, not a Vaultfire or Ghostkey statement. No commercial, IP, publication or integration commitment is made by this document.

**Reference commit for the v0.7 package:** `6c06f94a624554734a940d329177882f4e532a92`
**Manifest SHA-256 (raw bytes):** `sha256:30a9d2dd525dc593f01ade5a300d1f3572990ea8d1dd49b88c38201f8412ffff`

---

Subject: Model A v0.7 — receiver-held bindings, 34 computed cases across JS/Python/Go, and the written scope for Ghostkey

Hi Big Homie,

Thank you — your last note was sharp, and every point in it was fair. I went back to the fixture and closed the two gaps you named instead of just describing them.

The updated synthetic package is pinned here:

- Commit: `6c06f94a624554734a940d329177882f4e532a92`
- Package: https://github.com/coreguard-global/CoreGuard/tree/6c06f94a624554734a940d329177882f4e532a92/examples/vaultfire-model-a
- Scope: https://github.com/coreguard-global/CoreGuard/blob/6c06f94a624554734a940d329177882f4e532a92/docs/vaultfire/CG-VF-MODEL-A-SCOPE-v0.1.md
- Manifest SHA-256 (raw bytes): `sha256:30a9d2dd525dc593f01ade5a300d1f3572990ea8d1dd49b88c38201f8412ffff`

What changed since the 24-case package you reviewed:

1. The exact prepared artifact and the authorized preparer are now bound to independently held receiver expectations. `expected.artifact_digest` and `expected.preparer_id` live in `receiver-expectations.json`, and the preparation authority record must also name that same preparer. A self-consistent altered artifact fails as `HOLD / EXPECTED_ARTIFACT_DIGEST_MISMATCH` (A05b); a different preparer in the evidence or in the authority record fails as `HOLD / PREPARER_MISMATCH` (A11 and A11b).

2. Your case clarifications are explicit in the matrix. A07b is a distinct valid positive case (`REVIEW_ONLY / ALL_CHECKS_MATCH` for a delimiter-stuffed handoff identifier that produces a different structured replay key). A10 is included (`HOLD / MISSING_HANDOFF_ID`). The evaluation clock is fixed synthetic time `1766188805`, held in `receiverClock` inside `receiver-expectations.json`; it is not a wall clock and makes no distributed freshness claim. Maximum evidence age is 120 seconds, also receiver-held.

3. The package now has 34 evaluated cases, not 32: the original matrix plus A09c (receipt with an unexpected extra field, rejected as `HOLD / RECEIPT_INVALID` under the same rule set as the downstream consumer) and A14 (currency exponent disagrees with receiver-held currency metadata, rejected as `HOLD / CURRENCY_METADATA_MISMATCH`). Currency metadata is now receiver-held too, not read from the bundle.

4. I also closed the implementation gaps I had previously listed as open. Canonicalization is full RFC 8785 (JCS) with the unsafe-integer guard, verified against 12 bundled conformance vectors in both the JavaScript and Python verifiers. Trusted issuer authentication is built at synthetic/local scope: evidence carries an Ed25519 `issuer_attestation`, verified against a receiver-held `trustedIssuers` registry, and missing, unknown or invalid signatures fail closed (A13–A13d). Durable replay-consumption recording is built as a local file-backed store (`--replay-store`). The external manifest pin is required by default; `--unpinned-synthetic` is only an explicit local-demo opt-in and prints that it is not verification.

5. The JavaScript, Python and Go verifiers compute every outcome from the pinned inputs, never read the declared expected label as the decision, and emit byte-identical reports. The Go verifier is standalone, uses only the standard library and imports no CoreGuard packages; it checks raw file hashes and the exact file set before use and passes all 12 bundled JCS vectors. A01 and A07b are `REVIEW_ONLY`; the other 32 cases are `HOLD`. The downstream consumer accepts only `REVIEW_ONLY` receipts for `PRESENT_FOR_REVIEW` and denies payment, escrow release, settlement, delivery and invoice approval — including self-consistent relabeled or action-conflicting receipts.

On the written scope points you asked me to confirm for Ghostkey: yes to all of them, explicitly. The proposed Model A evaluation is zero-cost to both parties. Each party retains its existing intellectual property; no licence, assignment or rights grant is implied. Results and artifacts are retained privately for the agreed review only, and no public announcement, publication, redistribution or use of either party's name happens without separate written approval. There is no production access, live funds, wallet, customer data, credentials, payment execution, escrow release, settlement or delivery. Any implementation, integration, adapter, pilot, paid work or additional step requires separate written approval by both parties before it begins. The responsibilities in §5 of the scope are as you described: Vaultfire supplies the fictional request and authority expectations, CoreGuard prepares the bounded verification package, and both sides compare per-case results independently.

I want to be equally clear about what this does not prove. Real third-party custody of receiver expectations is not proven — both fixtures still ship in one synthetic package. Live authority sources, production key custody and HSM/KMS or PKI, a distributed replay ledger, production deployment, and an independent security audit are not built or claimed here. Those are boundary exclusions that need separate scope, systems access or an external reviewer, and I would rather keep them visible than blur them. What is proven is narrower and, I think, more useful: a deterministic, independently reproducible evidence boundary where an authorized preparation can reach an authorized reviewer, and where nothing in that verification can silently become financial permission.

If this aligns with what you and Ghostkey had in mind, the cleanest next step is a short written conformance note: you verify the pinned manifest and compute the decision table with your own reviewer against commit `6c06f94a` (or simply confirm the 34-case table from `receiver-expectations.json` and the inputs), and we compare named outcomes side by side. If a mismatch appears, we record it as a failure or not evaluated, never as a pass. If the boundary holds, I would be glad to discuss a narrowly scoped next step — an offline adapter exercise, a paid evaluation, or a joint reference note — with responsibilities, acceptance criteria and terms agreed in writing first. Longer term, I think this verification boundary could become a small, dependable component inside larger agent-finance stacks, and I would value exploring that with the right partner rather than rushing it.

Thank you again for the rigour you have brought to this. It has made the work sharper, and I appreciate the care you are taking with the boundaries.

Best regards,

Eslam Hesham Ramadan Ebady
Founder, CoreGuard Global
https://github.com/coreguard-global/CoreGuard
https://eslamx.vercel.app/
