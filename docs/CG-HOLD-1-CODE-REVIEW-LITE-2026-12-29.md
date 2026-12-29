# CG-HOLD-1 code-review-lite pass (2026-12-29)

Scope: hold replay/expiry code in `packages/hold-lifecycle/` and `test/integrations/hold-policy-authority.test.mjs`.

## Tool run

Focused scan command:

```bash
npx --yes github:masboyalexandria/code-review-lite \
  packages/hold-lifecycle test/integrations/hold-policy-authority.test.mjs
```

Result: **YELLOW** (exit 0), 4 files / 3274 lines.

- secrets: 0
- secret warnings: 0
- empty catches: 0
- swallowing catches: 1 (`packages/hold-lifecycle/index.mjs:1334`)
- debug leftovers: 4 (`packages/hold-lifecycle/index.mjs:1620`, `1621`, `1622`, `1626`)
- TODO/FIXME: 0
- oversized files: 3 (`index.mjs`, `policy-authority.mjs`, `reference-integrations.mjs`)
- long functions: 8
- missing test siblings: 3

The earlier repo-wide scan also reported RED from unrelated repository-wide heuristic findings (including secret-pattern warnings outside hold replay/expiry). Those were not in this review scope. The focused hold scan has no secret findings and no RED result.

## Fixed real findings

1. **Swallowed expiry-timer error** (`packages/hold-lifecycle/index.mjs`): the timer catch block now records the error in `lastTimerError` and exposes it with `getTimerError()`. The timer still fails closed and never creates an `ALLOW`. Covered by `hold lifecycle: timer records errors fail-closed instead of swallowing them`.
2. **Duplicate/replayed quorum votes** (manual review; not covered by Lite): original quorum counting used the raw number of accepted decisions, so one actor signing or submitting multiple release decisions could fill a multi-seat threshold. It now counts distinct voter actor ids per role. Covered by the duplicate-owner-release regression test.
3. **Undefined `policy.expiresAt` semantics** (manual review): the field was normalized into the snapshot but never enforced. It is now validated against `createdAt`, verified as part of the snapshot, enforced fail-closed at evaluation (`EXPIRED` / `POLICY_EXPIRED`), and decisions issued at/after policy expiry are rejected (`DECISION_AFTER_POLICY_EXPIRY`). Covered by the policy-expiry regression test.
4. **Role-bound key registry** (manual review): policy decisions previously fell back to an actor-only key lookup, which could ignore the claimed role if a caller used legacy short entries. Policy evaluation now requires the role-bound `role:actorId:keyId` entry. Covered by the role-bound key test.

## Style-only findings left unchanged

- The four debug-leftover hits are intentional CLI self-check output in `main()` (`index.mjs` lines 1620-1626), not diagnostic logging in library code.
- The three missing test-sibling hits are false positives: tests live in `test/integrations/hold-policy-authority.test.mjs` and `test/integrations/hold-lifecycle.test.mjs`.
- Oversized files and long functions are refactor/style debt. Splitting `createHoldLifecycle()`, `verifyPolicySnapshot()`, `evaluateHoldDecisions()`, and adjacent functions was left out of this correctness-focused pass.
- Review Lite explicitly does not provide deep correctness review; the manual findings above came from inspecting replay, quorum, key binding, and expiry paths.

## Documented residual limits

See the boundary paragraph in `docs/CG-HOLD-1.md`. In short: signer-claimed `issuedAt` with a 60-second future tolerance; trusted evaluator `now`; no external trusted timestamp, distributed ordering, or log durability; only fail-closed `HOLD_ON_CONFLICT` behavior for `disagreementRule`; external key-registry provisioning and signer clock accuracy remain caller responsibilities.
