import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  BOUNDARY_TEXT,
  OBSERVATION_WINDOW_SECONDS,
  PACKET_ID,
  RETRY_AFTER_SECONDS,
  SPEC,
  authSummary,
  canonicalJson,
  evaluateAuthState,
  identityConsumptionFor,
  packetDigest,
  runPacket,
} from "../../packages/x402/auth-state.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET = JSON.parse(readFileSync(join(REPO, "spec", "x402-auth-state-v0.1.json"), "utf8"));
const REPORT = runPacket(PACKET);
const BY_ID = new Map(REPORT.cases.map((c) => [c.caseId, c.result]));
const clone = (v) => JSON.parse(JSON.stringify(v));

const NOW = "2026-12-27T12:00:00Z";
const ATTEMPT = {
  purchaseId: "INV-4293-AUTH-001",
  network: "evm:base-sepolia",
  rail: "evm",
  transactionId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
};

test("x402 auth-state v0.1: frozen 12-vector packet passes 12/12, never emits can_still_be_paid and never reads the bit as payment", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(REPORT.passed, 12);
  assert.equal(REPORT.failed, 0);
  assert.equal(REPORT.cases.length, 12);
  assert.equal(OBSERVATION_WINDOW_SECONDS, 60);
  assert.equal(RETRY_AFTER_SECONDS, 2);
  assert.ok(BOUNDARY.includes("VERIFIED != SAFE"));
  assert.ok(BOUNDARY_TEXT.includes("elapsed >= 60"));
  assert.equal(packetDigest(PACKET), "cda7d4af971725b8120d16e9757232e128c4ad299e19a81d0696f38dd9ebf909");

  assert.deepEqual(REPORT.summary.byStatus, { "200": 3, "402": 2, "409": 4, "503": 3 });
  assert.equal(REPORT.summary.neverEmitsCanStillBePaid, true);
  assert.equal(REPORT.summary.authorizationBitNeverPaymentEvidence, true);
  for (const c of REPORT.cases) {
    assert.equal(c.result.canStillBePaid, false, `${c.caseId} must never allow can_still_be_paid`);
    assert.equal(c.result.oldAuthorizationCanStillBePaid, false);
    assert.equal(c.result.authorizationState.isPaymentEvidence, false);
    assert.equal(c.result.trustScope.canStillBePaidIsNeverEmitted, true);
    assert.equal(c.result.trustScope.wallClockUsed, false);
    assert.equal(c.result.trustScope.chainCheck, false);
  }
});

test("x402 auth-state v0.1: event decides, bit does not", () => {
  const bitOnly = BY_ID.get("authorization-bit-never-paid");
  assert.equal(bitOnly.verdict, "observation_pending_hold");
  assert.equal(bitOnly.statusCode, 409);
  assert.deepEqual(bitOnly.headers, { "Retry-After": "2" });
  assert.equal(bitOnly.reason, "authorization_bit_never_paid_pending");
  assert.equal(bitOnly.authorizationState.value, true);
  assert.equal(bitOnly.authorizationState.reading, "bit_only");
  assert.equal(bitOnly.canStillBePaid, false);
  assert.equal(bitOnly.coldCheck.required, true);
  assert.equal(bitOnly.coldCheck.network, ATTEMPT.network);
  assert.equal(bitOnly.coldCheck.transactionId, ATTEMPT.transactionId);

  const bitOnlyEarned = BY_ID.get("authorization-bit-true-read-absent-invalid-ready");
  assert.equal(bitOnlyEarned.verdict, "not_paid_earned");
  assert.equal(bitOnlyEarned.statusCode, 402);
  assert.equal(bitOnlyEarned.freshAttemptAllowed, true);
  assert.equal(bitOnlyEarned.reason, "authorization_bit_never_paid_after_window");

  const eventPaid = BY_ID.get("authorization-bit-false-event-used-paid");
  assert.equal(eventPaid.verdict, "paid");
  assert.equal(eventPaid.statusCode, 200);
  assert.deepEqual(eventPaid.headers, {});
  assert.equal(eventPaid.reason, "authorization_used_event_paid");
  assert.equal(eventPaid.bitContradictedByEvent, true);
  assert.equal(eventPaid.authorizationState.value, false);
  assert.equal(eventPaid.authorizationState.reading, "contradicted_by_event");
  assert.equal(eventPaid.freshAttemptAllowed, false);
});

test("x402 auth-state v0.1: canceled observation-pending hold at 59s, not-paid earned at the inclusive 60s boundary", () => {
  const at59 = BY_ID.get("canceled-observation-pending-hold-at-59s");
  assert.equal(at59.verdict, "observation_pending_hold");
  assert.equal(at59.statusCode, 409);
  assert.deepEqual(at59.headers, { "Retry-After": "2" });
  assert.equal(at59.state, "observation_pending_hold");
  assert.equal(at59.elapsedChainSeconds, 59);
  assert.equal(at59.reason, "canceled_observation_pending_hold");
  assert.equal(at59.freshAttemptAllowed, false);
  assert.equal(at59.newAuthorizationRequired, false);
  assert.equal(at59.canStillBePaid, false);
  assert.equal(at59.oldAuthorizationCanStillBePaid, false);
  assert.equal(at59.coldCheck.required, true);
  assert.equal(at59.authorizationState.reading, "bit_true_but_canceled");

  const at60 = BY_ID.get("canceled-not-paid-earned-at-60s");
  assert.equal(at60.verdict, "not_paid_earned");
  assert.equal(at60.statusCode, 402);
  assert.deepEqual(at60.headers, {});
  assert.equal(at60.state, "not_paid_earned");
  assert.equal(at60.elapsedChainSeconds, 60);
  assert.equal(at60.freshAttemptAllowed, true);
  assert.equal(at60.newAuthorizationRequired, true);
  assert.equal(at60.oldAuthorizationCanStillBePaid, false);
  assert.equal(at60.canStillBePaid, false);
  assert.equal(at60.reason, "canceled_not_paid_earned_after_chain_time_window");

  // One second earlier with a fresh chain time stays a hold.
  const at = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:01Z" }],
      decisionChainTime: NOW,
    },
    "boundary",
  );
  assert.equal(at.statusCode, 409);
  const at60Again = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:00Z" }],
      decisionChainTime: NOW,
    },
    "boundary-60",
  );
  assert.equal(at60Again.statusCode, 402);
  assert.equal(at60Again.freshAttemptAllowed, true);
});

test("x402 auth-state v0.1: unreadable event holds 409 then 503 and is never answered 200", () => {
  const fresh = BY_ID.get("unreadable-event-holds-409-then-503-in-window");
  assert.equal(fresh.verdict, "unreadable_hold");
  assert.equal(fresh.statusCode, 409);
  assert.deepEqual(fresh.headers, { "Retry-After": "2" });
  assert.equal(fresh.eventSeen, "unreadable");
  assert.equal(fresh.eventReadable, false);
  assert.equal(fresh.reason, "event_unreadable_never_paid");
  assert.equal(fresh.coldCheck.required, true);
  assert.equal(fresh.freshAttemptAllowed, false);

  const stuck = BY_ID.get("unreadable-event-holds-503-when-stuck");
  assert.equal(stuck.verdict, "unreadable_hold");
  assert.equal(stuck.statusCode, 503);
  assert.deepEqual(stuck.headers, {});
  assert.equal(stuck.state, "unreadable_hold_stuck");
  assert.equal(stuck.retryAfterSeconds, null);
  assert.equal(stuck.freshAttemptAllowed, false);
  assert.equal(stuck.canStillBePaid, false);

  for (const result of [fresh, stuck]) {
    assert.notEqual(result.statusCode, 200);
    assert.equal(result.authorizationState.isPaymentEvidence, false);
  }
});

test("x402 auth-state v0.1: alreadyPaid and recovery settlement are named beside the result and conflicts hold at 503", () => {
  const already = BY_ID.get("already-paid-before-signing");
  assert.equal(already.verdict, "paid");
  assert.equal(already.statusCode, 200);
  assert.equal(already.reason, "already_paid_before_signing");
  assert.deepEqual(already.alreadyPaid, {
    present: true,
    value: true,
    source: "caller_supplied_server_state",
  });
  assert.equal(already.freshAttemptAllowed, false);

  const recovery = BY_ID.get("recovery-names-settlement");
  assert.equal(recovery.verdict, "paid");
  assert.equal(recovery.statusCode, 200);
  assert.equal(recovery.reason, "recovery_named_settlement");
  assert.deepEqual(recovery.recoverySettlement, {
    present: true,
    value: "settled",
    source: "caller_supplied_server_state",
    namedBesideResult: true,
  });

  const conflict = BY_ID.get("already-paid-vs-recovery-conflict-holds");
  assert.equal(conflict.verdict, "event_conflict_hold");
  assert.equal(conflict.statusCode, 503);
  assert.deepEqual(conflict.conflicts, ["already_paid_vs_recovery_not_settled"]);
  assert.equal(conflict.freshAttemptAllowed, false);

  const landedFailed = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: true,
      eventRead: "omitted",
      recovery: { settlement: "landed_failed" },
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:30Z",
    },
    "recovery-failed",
  );
  assert.equal(landedFailed.verdict, "not_paid_earned");
  assert.equal(landedFailed.statusCode, 402);
  assert.equal(landedFailed.reason, "recovery_named_landed_failed");
  assert.equal(landedFailed.freshAttemptAllowed, true);
});

test("x402 auth-state v0.1: identity consumption prints per rail and conflicting events hold at 503", () => {
  const hedera = BY_ID.get("hedera-rail-identity-consumed-at-consensus");
  assert.deepEqual(hedera.identityConsumption, identityConsumptionFor("hedera"));
  assert.equal(hedera.identityConsumption.rule, "consensus_txid");
  assert.equal(hedera.identityConsumption.cancelFreesIdentity, false);
  assert.equal(hedera.identityConsumption.feesChargedOnConsensus, true);
  assert.equal(hedera.statusCode, 409);

  const evm = identityConsumptionFor("evm");
  assert.equal(evm.rule, "authorization_nonce");
  assert.equal(evm.cancelFreesIdentity, true);
  assert.equal(evm.feesChargedOnConsensus, false);
  assert.equal(identityConsumptionFor("other").rule, "unknown_rail");
  assert.equal(identityConsumptionFor("other").cancelFreesIdentity, null);

  const conflict = BY_ID.get("used-and-canceled-events-conflict-holds");
  assert.equal(conflict.verdict, "event_conflict_hold");
  assert.equal(conflict.statusCode, 503);
  assert.deepEqual(conflict.headers, {});
  assert.deepEqual(conflict.conflicts, ["used_and_canceled_events_both_present"]);
  assert.equal(conflict.freshAttemptAllowed, false);
  assert.equal(conflict.canStillBePaid, false);

  const invalid = evaluateAuthState({ attempt: clone(ATTEMPT), decisionChainTime: "not-a-date" }, "bad");
  assert.equal(invalid.verdict, "invalid_evidence");
  assert.equal(invalid.statusCode, null);
  assert.equal(invalid.canStillBePaid, false);
});

test("x402 auth-state v0.1: mutated expectation fails the packet and summary never allows a fresh signing inside the branch", () => {
  const mutated = clone(PACKET);
  mutated.vectors.find((v) => v.id === "unreadable-event-holds-503-when-stuck").expected.statusCode = 200;
  const report = runPacket(mutated);
  assert.equal(report.failed, 1);
  assert.equal(report.passed, 11);
  assert.equal(authSummary(REPORT).neverEmitsCanStillBePaid, true);
  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
});
