# Reply draft — VF-CG-02-R2 signed bundle confirmed and evidence frozen

Draft for the account owner to review and send from their own account. It is
not sent by repository automation. It claims no partnership, investment,
endorsement, funding or customer relationship.

---

Hi Big Homie,

Confirmed — and thank you for the independent derivation and the clean
handoff. I received the attached `signed-attestations.json` byte-for-byte and
kept the original untouched.

- File size: 26,109 bytes
- SHA-256: `b078ea159901f428ea02717ea9a799b9d780df2e1ed639a4f281fa47c0e372ab`
- 33 test-only Ed25519 signatures verified against the public key pinned in
  `signer-contract.json`, for issuer
  `vf-r2-synthetic-review-issuer-1` and key `vf-r2-test-ed25519-1`
- A13 has no attestation entry, as agreed

No expected-outcome keys were present or read.

I then ran the full CoreGuard-side path on the frozen R2 set: evidence build,
JavaScript, Python and Go evaluation, freeze, and byte-identical verification
rerun. The result is frozen and reproducible:

- Evidence package: 93,760 bytes,
  `sha256:431a26772c071cc2d3b9139e932304938ade9276c955fa69aa948e08bc152b43`
- Evaluation report: 10,697 bytes,
  `sha256:593fdcc5620432c0439307912c39764082dcb4be3255098cb5b3ee7e9a81ddab`
- Freeze manifest: 4,948 bytes,
  `sha256:9d26c71715ea8a63bbf9d48aba8e389ae6f0a61b2ffd2151d374f66cbbfc5153`
- Cross-language parity: `javascript+python+go`
- Rerun check: `REPRODUCED: report bytes identical (parity javascript+python+go)`
  and `FREEZE VERIFIED`
- 34 cases: 2 `REVIEW_ONLY`, 32 `HOLD`, 0 `NOT_EVALUATED`.
- A13 is retained in the 34-case report as `HOLD` /
  `ISSUER_ATTESTATION_MISSING`

Every decision, reason and evidence digest for all 34 cases is recorded in
`docs/vaultfire/VF-CG-02-R2-EXECUTION-RECORD.md`, and the exact frozen run
tree is under
`examples/vaultfire-model-a-r2-fixture/runs/2027-01-02-vaultfire-signed-bundle/`.

I have not received or opened your expected-outcome table, so the comparison
has not run. The run record is in state
`FROZEN_AWAITING_EXPECTED_OUTCOMES`. Once you confirm the bundle digest and our
freeze/report digests on your side, send the expected-outcome table with its
raw-byte SHA-256 and we will compare it only against the frozen report.

The original Model A evaluation remains `NOT_EVALUATED`, and all of this stays
clearly labelled as offline, fictional, review-only evidence.

On the joint design pilot: I am interested, and I want to be straightforward
about one constraint. CoreGuard does not currently have a budget to fund a
paid pilot. I can put founder time into a tightly bounded, no-cost design
phase — one use case, integration boundary, deliverable, acceptance criteria,
named owners and a go/no-go — and I would rather keep that honest and small
than pretend we can absorb open-ended engineering. Anything beyond that needs
an agreed funding route: a Vaultfire-sponsored pilot, a customer-funded
engagement, or a joint structure with scope and ownership written down before
work starts.

What we have here is larger than one fixture: a repeatable way to verify who
authorized what, over exact bytes, with the same answer from three independent
implementations, and a clean stop when evidence is missing. That is the part
worth designing around.

Thanks again for the rigor on your side. Let's close the evidence phase the
same way we ran it.

Best,

Eslam Hesham
Founder, CoreGuard Global
