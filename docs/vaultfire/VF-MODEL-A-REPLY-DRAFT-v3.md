# Draft Reply to Vaultfire — Model A receiver bindings, red-team fixes, scope confirmations (send manually)

_Send with the three private attachments kept outside the public repo: `Ghostkey-Brief.pdf`, `Next-Step-Options.pdf`, `Trust-Boundary-Note.pdf`._

Hi Big Homie,

Thank you for the careful read. You found the two places where the package still leaned on its own claims instead of the receiver's expectations, and you were right.

I fixed both in the fixture rather than in the wording:

- `receiver-expectations.json` now carries the expected prepared-artifact digest and the accepted preparer identity (both at the request level and on the preparation authority expectation). The JavaScript and Python verifiers compare the canonical artifact against both the declared digest and the receiver-held digest, and compare the evidence preparer and the preparation authority record against the accepted preparer. A self-consistent altered artifact fails closed with `EXPECTED_ARTIFACT_DIGEST_MISMATCH`; a preparer mismatch fails closed with `PREPARER_MISMATCH`. Missing receiver expectations fail closed too.
- Three new cases make those paths explicit: A05b, A11 and A11b, and A12 adds the stale-evidence path (`EVIDENCE_STALE` against the receiver-held maximum evidence age). The matrix is now 28 cases, and both verifiers still produce byte-identical reports and agree on all 28 outcomes.
- I also made the clarifications you asked for: A07b is a distinct valid positive case (a delimiter-stuffed handoff id is a different structured replay key, so it returns `REVIEW_ONLY`), A10 is included (missing/empty handoff id → `HOLD`), and the evaluation clock is explicitly synthetic and fixed at `1766188805`.

I also ran a red-team pass on the package myself and fixed the three findings that mattered most, in code and in tests:

- The external manifest pin is required by default. Both verifiers fail closed with `MANIFEST_PIN_REQUIRED` unless `--expected-manifest-sha256` is supplied. `--unpinned-synthetic` is the only unpinned path: an explicit local-demo opt-in that prints that the pin is not enforced.
- Evaluation time and maximum evidence age are receiver-held. They live in `receiverClock` inside `receiver-expectations.json` (schema `receiver-expectations/3`, bundle schema `bundle/4`) and are never read from `bundle.json`. A missing or invalid receiver clock fails closed with `RECEIVER_CLOCK_INVALID`.
- Both strict parsers now reject `__proto__`, `constructor` and `prototype` object keys (`FORBIDDEN_KEY`). That closes a JavaScript/Python divergence where the same bytes gave two different decisions.

Still open and stated as such: replay consumption is modelled by a static receiver-held list; issuer authentication and genuine external custody of receiver expectations are not built.

On the written scope, confirmed exactly as you put it: zero cost to both parties; each party retains its existing IP and grants no licence; results and artifacts stay private for the agreed review only; no public announcement, publication, redistribution or use of either name without separate written approval; no production access, financial action, customer data or credentials; and any implementation, adapter, pilot, commercial arrangement or additional work needs separate written approval from both sides before it starts. The responsibilities in the scope are the ones we proposed, and I agree they are ready for Ghostkey's review.

The updated package is in PR #306 on CoreGuard:

- PR: https://github.com/coreguard-global/CoreGuard/pull/306
- Package: `examples/vaultfire-model-a/`
- Fixture commit: `49334b94`
- Manifest SHA-256: `5adabfd5ae26d8fcbe8ea4797a70afbda706fd9df7f40deb2a37c1c71dc5295e`
- Updated scope and confirmations: `docs/vaultfire/CG-VF-MODEL-A-SCOPE-v0.1.md` (§12–§13)

I left the frozen VF-CG-03 fixture and the v1 files untouched. If this closes your two points, please put it in front of Ghostkey with my thanks.

To make that easy for him, I attached three short documents: a two-page brief with three questions where his technical view matters most, a one-page note with three bounded options for a next step, and a short design note on the trust boundary the package does not build yet (issuer signatures and truly external receiver expectations). If a 20-minute call with Ghostkey is easier than reading, I am glad to make it happen at whatever time suits him.

If he wants any acceptance case or scope line adjusted, I would rather adjust it before the evaluation than explain a gap after it. And if anything in the package should be challenged before you spend more time on it, tell me and I will take it seriously.

Appreciate the standard you are holding this to. It is making the work sharper.

Best regards,

Eslam Hesham Ramadan Ebady
Founder — CoreGuard Global
https://github.com/coreguard-global/CoreGuard
https://eslamx.vercel.app/
