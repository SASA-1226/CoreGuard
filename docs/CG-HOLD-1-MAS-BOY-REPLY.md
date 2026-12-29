# Reply to Mas Boy — Hold escalation, expiry ordering, and modified-action boundary

**Status:** Ready-to-send founder reply. Not yet posted externally. It records the answer to Mas Boy's timestamp question and the follow-up changes on `main`.

---

Mas — this is the kind of review that earns a permanent place in the design notes.

You put your finger on the exact reason the two guardrails only work together. Disjoint members with an equal threshold is a relabelling exercise. A higher threshold drawn from the original pool is the same people voting twice. The conjunction is what makes escalation a genuinely different authority. And binding every decision to `holdId` + `actionHash` + `policySnapshotDigest` is what keeps that authority attached to one action and one frozen policy instead of letting it drift onto a different action or a rewritten policy later. Your "exact SHA checked: NOT ESTABLISHED" analogy is right on the money: a valid result attached to the wrong subject is still invalid, and the system must not quietly upgrade it.

On your question — signing time or recording time — my answer is **recording time**, and the code now enforces that reading.

Signing time (`issuedAt`) is a provenance bound, not permission to extend the window. Two conditions must both hold:

1. The escalation approval must have been signed strictly before the escalation window closes. An `issuedAt` at or after expiry is rejected as `ESCALATION_DECISION_AFTER_EXPIRY`.
2. The first trusted moment at which the system records or evaluates that approval must also be strictly before the window closes. At or after expiry, the result is `EXPIRED` / `ESCALATION_WINDOW_EXPIRED`, `decision: "HOLD"`, `releaseAuthorized: false`, and `neverAllowed: true` — even if enough pre-expiry signatures exist.

Your instinct is the correct one for a simple reason: before the approval is recorded, the system cannot prove it held it. If signing time alone decided, a signature that sat in someone's pocket through the deadline could be produced afterward and unlock a window that had already closed. That turns a time box into a suggestion. Recording time is the first moment the policy can actually count the vote, so it is the time that must beat the deadline. I added an explicit regression test for the case you described: two valid escalation approvals signed before expiry, first recorded/evaluated one second after expiry, and the result stays `EXPIRED` / `HOLD`.

I also closed the two follow-up edges around the earlier guardrails:

- **Modified action is a new hold, not an amendment.** A changed action changes `actionHash`; original approvals are rejected with `POLICY_SNAPSHOT_MISMATCH` or `ACTION_HASH_MISMATCH` and cannot release the modified action. The regression test covers both the cross-snapshot case and a fresh approval signed against the new snapshot but the old action hash.
- **Duplicate escalation signing keys are rejected at verification too.** Snapshot creation already rejected them, but `verifyPolicySnapshot()` now rejects duplicate escalation key ids even if someone recomputes the snapshot digest. One key cannot wear two member hats.
- **Time-boxed fail-closed ordering** from PR #319 is in place: at or after the deadline, `EXPIRED` wins before any quorum check, so the system never upgrades a timeout into an allow.

The reference implementation is in `packages/hold-lifecycle/policy-authority.mjs`, with the regression coverage in `test/integrations/hold-policy-authority.test.mjs` and the rewritten rules in `docs/CG-HOLD-1.md`, all on `main`. I am keeping the honest boundary visible: this is an in-process reference over signed decisions and a frozen snapshot. It uses the evaluator's trusted `now` as the first proveable observation time; it does not claim a distributed log, hardware timestamp, or cross-region clock ordering. Those would be separate work, and I would rather name that than pretend the JSON fixture is a production timestamp authority.

And yes — I would genuinely value your `code-review-lite` pass over the replay/expiry code. Please send whatever it finds. I will treat each finding as something to fix or to document as a real limit, not something to argue away. That is exactly the kind of second pair of eyes that makes the boundary harder to fool.

Thanks again for pushing on the parts that are easy to hand-wave.

Best,
Eslam Hesham Ramadan Ebady
Founder, CoreGuard Global
https://github.com/coreguard-global/CoreGuard
https://eslamx.vercel.app/
