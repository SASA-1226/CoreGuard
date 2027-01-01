# AER-1 x CoreGuard — Milestone 3 delivery note: Native Record Bridge

Milestone 3 is implemented in `examples/aer1-milestone3/` (`m3.mjs`,
`standalone-verify.mjs`, README) with tests in
`test/integrations/aer1-milestone3.test.mjs`. The committed reproduction bundle
and run report live in `interop/aer1-native-record-bridge/`.

It closes the seven gaps named after the Milestone 2 review without weakening
any boundary carried forward from Milestones 1 and 2.

| Gap | What is now implemented | What stays open / not claimed |
| --- | --- | --- |
| Native record | `captureNativeDecision()` calls the real `decidePayment()` in `packages/agent-commerce/decision.mjs` (CG-DECIDE/1) and records the returned decision with provenance. The cold verifier recomputes the decision table from outcome and policy, so a hand-edited decision fails even with a valid issuer signature. | Inputs are synthetic fixtures; no live production authorization service. |
| Exact bytes | The record is serialized once at capture time and that exact `Buffer` is `native_decision.json`. Its SHA-256 is computed from the same bytes. Verification compares the file bytes to canonical form and pins them in the manifest. | Integrity of bytes does not prove the input reflected a real payment. |
| Signature attribution | Detached Ed25519 signature over the exact decision bytes (`key_id`, byte length, signed SHA-256). Verification uses an external trust anchor with required out-of-band pin, role `issuer`, validity window and revocation list. | Key possession only; key custody is not KMS/HSM managed here. |
| Full tool-call binding | The decision reference includes `tool_call_hash` and the full canonical tool call (name plus every argument). Offer, execution and handover carry it; changing a nested argument is rejected even after re-signing the chain. | Proves the chain matches the decision, not that the result is correct. |
| Replay | `claimNativeSingleUse()` uses atomic exclusive directory creation over decision id, nonce and record hash; concurrent processes race and exactly one wins. The verifier rejects a decision already in a supplied consumed-decision set. | Same-host filesystem claim or verifier-owned set; not distributed consensus or multi-region storage. |
| Trusted time | No witness gives `TRUSTED TIME: UNVERIFIED` and `Temporal=UNVERIFIED`. Plain timestamps are consistency checks only. Only a pinned independent witness inside the authorization window produces `NATIVE RECORD FULLY VERIFIED`. | Trust in the witness is only as strong as its pinned key. |
| Independent reproduction | The bundle verifier is a single self-contained file using Node built-ins only, with no repository imports, account or network. `scripts/aer1-milestone3-repro.mjs --check` rebuilds and compares every byte; committed pins and report are in `interop/aer1-native-record-bridge/`. | Two runs of the same package are not third-party correctness; independent review is still invited. |

## Three axes and honest outcome

Without a witness the outcome is `NATIVE RECORD VERIFIED (TRUSTED TIME UNVERIFIED)`
with `Binding=VERIFIED, Attribution=VERIFIED, Temporal=UNVERIFIED`. With a valid
pinned witness inside the window it is `NATIVE RECORD FULLY VERIFIED`. A missing
or invalid witness never promotes trusted time.

## Boundary

Synthetic inputs, fixtures and test keys only. No production authorization
service, no trusted clock, no distributed replay store and no external audit are
claimed. Passing checks do not prove the work was correct or the policy was fair.
The earlier Milestone 2 note is [AER1-COREGUARD-MILESTONE2.md](AER1-COREGUARD-MILESTONE2.md).
