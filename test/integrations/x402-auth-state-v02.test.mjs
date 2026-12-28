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
} from "../../packages/x402/auth-state-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-auth-state-v0.2.json");
const PACKET_TEXT = readFileSync(PACKET_PATH, "utf8");
const PACKET = JSON.parse(PACKET_TEXT);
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
const RP = { node: "cold-node-evm-a", at: "2026-12-27T12:00:00Z" };

test("x402 auth-state v0.2: frozen 19-vector packet passes 19/19, never emits can_still_be_paid and never reads the bit as payment", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.supersedes, "x402-auth-state-v0.1");
  assert.equal(REPORT.passed, 19);
  assert.equal(REPORT.failed, 0);
  assert.equal(REPORT.cases.length, 19);
  assert.equal(OBSERVATION_WINDOW_SECONDS, 60);
  assert.equal(RETRY_AFTER_SECONDS, 2);
  assert.ok(BOUNDARY.includes("VERIFIED != SAFE"));
  assert.ok(BOUNDARY.includes("Bare readable absence is never earned not-paid without proven coverage"));
  assert.ok(BOUNDARY_TEXT.includes("coverage with a read position is proven"));
  assert.equal(Buffer.byteLength(PACKET_TEXT, "utf8"), 77496);
  assert.equal(packetDigest(PACKET), "6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17");

  assert.deepEqual(REPORT.summary.byStatus, { "200": 3, "402": 3, "409": 6, "503": 4 });
  assert.deepEqual(REPORT.summary.byVerdict, {
    observation_pending_hold: 6,
    paid: 3,
    not_paid_earned: 3,
    invalid_evidence: 3,
    unreadable_hold: 2,
    event_conflict_hold: 2,
  });
  assert.equal(REPORT.summary.neverEmitsCanStillBePaid, true);
  assert.equal(REPORT.summary.authorizationBitNeverPaymentEvidence, true);
  for (const c of REPORT.cases) {
    assert.equal(c.result.canStillBePaid, false, `${c.caseId} must never allow can_still_be_paid`);
    assert.equal(c.result.oldAuthorizationCanStillBePaid, false);
    assert.equal(c.result.authorizationState.isPaymentEvidence, false);
    assert.equal(c.result.trustScope.canStillBePaidIsNeverEmitted, true);
    assert.equal(c.result.trustScope.wallClockUsed, false);
    assert.equal(c.result.trustScope.chainCheck, false);
    assert.equal(c.result.trustScope.coverageRequiredForReadableAbsence, true);
    assert.equal(c.result.trustScope.bareReadableAbsenceNeverEarns402, true);
  }
});

test("x402 auth-state v0.2: a readable read with no events holds at 60s without proven coverage and never earns 402 or freshAttemptAllowed", () => {
  const bareAt60 = BY_ID.get(
    "authorization-bit-true-read-absent-without-coverage-holds-at-60s",
  );
  assert.equal(bareAt60.verdict, "observation_pending_hold");
  assert.equal(bareAt60.statusCode, 503);
  assert.equal(bareAt60.state, "observation_pending_hold_stuck");
  assert.equal(bareAt60.action, "hold_503_manual_reconcile");
  assert.equal(bareAt60.reason, "authorization_bit_never_paid_without_coverage");
  assert.equal(bareAt60.elapsedChainSeconds, 60);
  assert.equal(bareAt60.coverageProven, false);
  assert.equal(bareAt60.coverageSinceChainTime, null);
  assert.equal(bareAt60.readPosition, null);
  assert.equal(bareAt60.freshAttemptAllowed, false);
  assert.equal(bareAt60.newAuthorizationRequired, false);
  assert.equal(bareAt60.notPaidBasis, null);
  assert.equal(bareAt60.coldCheck.required, true);
  assert.equal(bareAt60.authorizationState.value, true);
  assert.equal(bareAt60.authorizationState.reading, "bit_only");

  const bareAt120 = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: true,
      eventRead: "readable",
      events: [],
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:58:00Z",
    },
    "bare-120",
  );
  assert.equal(bareAt120.statusCode, 503);
  assert.equal(bareAt120.verdict, "observation_pending_hold");
  assert.equal(bareAt120.state, "observation_pending_hold_stuck");
  assert.equal(bareAt120.freshAttemptAllowed, false);
  assert.equal(bareAt120.reason, "authorization_bit_never_paid_without_coverage");

  const bareFalseAt60 = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: false,
      eventRead: "readable",
      events: [],
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:00Z",
    },
    "bare-false-60",
  );
  assert.equal(bareFalseAt60.statusCode, 503);
  assert.equal(bareFalseAt60.freshAttemptAllowed, false);
  assert.equal(bareFalseAt60.reason, "no_payment_event_without_coverage");
  assert.equal(bareFalseAt60.coverageProven, false);

  const freshAt30 = BY_ID.get("authorization-bit-never-paid");
  assert.equal(freshAt30.verdict, "observation_pending_hold");
  assert.equal(freshAt30.statusCode, 409);
  assert.deepEqual(freshAt30.headers, { "Retry-After": "2" });
  assert.equal(freshAt30.reason, "authorization_bit_never_paid_pending");
  assert.equal(freshAt30.freshAttemptAllowed, false);
  assert.equal(freshAt30.coverageProven, false);
  assert.equal(freshAt30.coldCheck.network, ATTEMPT.network);
  assert.equal(freshAt30.coldCheck.transactionId, ATTEMPT.transactionId);

  for (const result of [bareAt60, bareAt120, bareFalseAt60, freshAt30]) {
    assert.notEqual(result.statusCode, 402);
    assert.equal(result.freshAttemptAllowed, false);
  }
});

test("x402 auth-state v0.2: proven coverage or a readable AuthorizationCanceled event crossing 60s earns 402 with freshAttemptAllowed", () => {
  const covered = BY_ID.get("readable-absence-with-coverage-earns-402");
  assert.equal(covered.verdict, "not_paid_earned");
  assert.equal(covered.statusCode, 402);
  assert.equal(covered.elapsedChainSeconds, 60);
  assert.equal(covered.freshAttemptAllowed, true);
  assert.equal(covered.newAuthorizationRequired, true);
  assert.equal(covered.oldAuthorizationCanStillBePaid, false);
  assert.equal(covered.reason, "authorization_bit_never_paid_after_window_with_coverage");
  assert.equal(covered.coverageProven, true);
  assert.equal(covered.coverageSinceChainTime, "2026-12-27T11:59:00Z");
  assert.deepEqual(covered.readPosition, RP);
  assert.equal(covered.notPaidBasis, "covered_readable_absence");

  const coveredTopLevel = BY_ID.get(
    "readable-absence-with-evidence-since-and-read-position-earns-402",
  );
  assert.equal(coveredTopLevel.statusCode, 402);
  assert.equal(coveredTopLevel.freshAttemptAllowed, true);
  assert.equal(coveredTopLevel.reason, "no_payment_event_after_window_with_coverage");
  assert.equal(coveredTopLevel.coverageProven, true);
  assert.deepEqual(coveredTopLevel.readPosition, {
    node: "cold-node-evm-b",
    at: "2026-12-27T12:00:00Z",
  });
  assert.equal(coveredTopLevel.notPaidBasis, "covered_readable_absence");

  const coveredInside = BY_ID.get("readable-absence-with-coverage-inside-window-holds");
  assert.equal(coveredInside.statusCode, 409);
  assert.equal(coveredInside.elapsedChainSeconds, 30);
  assert.equal(coveredInside.coverageProven, true);
  assert.equal(coveredInside.freshAttemptAllowed, false);
  assert.equal(coveredInside.reason, "no_payment_event_pending");

  const at59 = evaluateAuthState(
    {
      attempt: clone(ATTEMPT),
      authorizationState: true,
      eventRead: "readable",
      events: [],
      coverage: { sinceChainTime: "2026-12-27T11:59:01Z", readPosition: RP },
      decisionChainTime: NOW,
    },
    "covered-59",
  );
  assert.equal(at59.statusCode, 409);
  assert.equal(at59.coverageProven, true);
  assert.equal(at59.freshAttemptAllowed, false);

  const canceled59 = BY_ID.get("canceled-observation-pending-hold-at-59s");
  assert.equal(canceled59.statusCode, 409);
  assert.deepEqual(canceled59.headers, { "Retry-After": "2" });
  assert.equal(canceled59.reason, "canceled_observation_pending_hold");
  assert.equal(canceled59.freshAttemptAllowed, false);
  assert.equal(canceled59.coverageProven, false);

  const canceled60 = BY_ID.get("canceled-not-paid-earned-at-60s");
  assert.equal(canceled60.verdict, "not_paid_earned");
  assert.equal(canceled60.statusCode, 402);
  assert.equal(canceled60.elapsedChainSeconds, 60);
  assert.equal(canceled60.freshAttemptAllowed, true);
  assert.equal(canceled60.newAuthorizationRequired, true);
  assert.equal(canceled60.reason, "canceled_not_paid_earned_after_chain_time_window");
  assert.equal(canceled60.notPaidBasis, "canceled_event_past_window");
  assert.equal(canceled60.coverageProven, false);
  assert.equal(canceled60.readPosition, null);
});

test("x402 auth-state v0.2: read position without a window holds, malformed coverage and read position fail closed", () => {
  const noWindow = BY_ID.get("readable-absence-with-read-position-without-since-holds");
  assert.equal(noWindow.verdict, "observation_pending_hold");
  assert.equal(noWindow.statusCode, 409);
  assert.equal(noWindow.coverageProven, false);
  assert.equal(noWindow.freshAttemptAllowed, false);
  assert.deepEqual(noWindow.readPosition, {
    node: "cold-node-evm-c",
    at: "2026-12-27T12:00:00Z",
  });
  assert.equal(noWindow.reason, "authorization_bit_never_paid_pending");

  const missingRp = BY_ID.get("readable-absence-with-missing-read-position-invalid");
  assert.equal(missingRp.verdict, "invalid_evidence");
  assert.equal(missingRp.statusCode, null);
  assert.equal(missingRp.reason, "invalid_read_position");
  assert.equal(missingRp.freshAttemptAllowed, false);
  assert.equal(missingRp.canStillBePaid, false);

  const beforeWindow = BY_ID.get("readable-absence-with-read-position-before-window-invalid");
  assert.equal(beforeWindow.verdict, "invalid_evidence");
  assert.equal(beforeWindow.statusCode, null);
  assert.equal(beforeWindow.reason, "invalid_read_position");
  assert.equal(beforeWindow.freshAttemptAllowed, false);

  const missingSince = BY_ID.get("readable-absence-with-coverage-missing-since-invalid");
  assert.equal(missingSince.verdict, "invalid_evidence");
  assert.equal(missingSince.statusCode, null);
  assert.equal(missingSince.reason, "invalid_coverage");
  assert.equal(missingSince.freshAttemptAllowed, false);

  const malformed = [
    [{ attempt: clone(ATTEMPT), authorizationState: true, eventRead: "readable", events: [], coverage: "yes", decisionChainTime: NOW }, "invalid_coverage"],
    [{ attempt: clone(ATTEMPT), authorizationState: true, eventRead: "readable", events: [], coverage: { sinceChainTime: "2026-12-27T11:59:00Z", readPosition: { node: "", at: NOW } }, decisionChainTime: NOW }, "invalid_read_position"],
    [{ attempt: clone(ATTEMPT), authorizationState: true, eventRead: "readable", events: [], coverage: { sinceChainTime: "2026-12-27T11:59:00Z", readPosition: { node: "n", at: "2026-12-27T12:00:01Z" } }, decisionChainTime: NOW }, "invalid_read_position"],
    [{ attempt: clone(ATTEMPT), authorizationState: true, eventRead: "readable", events: [], evidenceSinceChainTime: "bad", readPosition: RP, decisionChainTime: NOW }, "invalid_evidence_since_chain_time"],
    [{ attempt: clone(ATTEMPT), authorizationState: true, eventRead: "readable", events: [], readPosition: { node: "n", at: "not-a-date" }, decisionChainTime: NOW }, "invalid_read_position"],
  ];
  for (const [input, reason] of malformed) {
    const result = evaluateAuthState(input, "malformed");
    assert.equal(result.verdict, "invalid_evidence");
    assert.equal(result.reason, reason);
    assert.equal(result.statusCode, null);
    assert.equal(result.freshAttemptAllowed, false);
    assert.equal(result.canStillBePaid, false);
  }
});

test("x402 auth-state v0.2: event decides bit does not, unreadable holds 409 then 503", () => {
  const eventPaid = BY_ID.get("authorization-bit-false-event-used-paid");
  assert.equal(eventPaid.verdict, "paid");
  assert.equal(eventPaid.statusCode, 200);
  assert.equal(eventPaid.reason, "authorization_used_event_paid");
  assert.equal(eventPaid.bitContradictedByEvent, true);
  assert.equal(eventPaid.authorizationState.reading, "contradicted_by_event");
  assert.equal(eventPaid.freshAttemptAllowed, false);

  const fresh = BY_ID.get("unreadable-event-holds-409-then-503-in-window");
  assert.equal(fresh.verdict, "unreadable_hold");
  assert.equal(fresh.statusCode, 409);
  assert.deepEqual(fresh.headers, { "Retry-After": "2" });
  assert.equal(fresh.reason, "event_unreadable_never_paid");
  assert.equal(fresh.freshAttemptAllowed, false);

  const stuck = BY_ID.get("unreadable-event-holds-503-when-stuck");
  assert.equal(stuck.verdict, "unreadable_hold");
  assert.equal(stuck.statusCode, 503);
  assert.equal(stuck.state, "unreadable_hold_stuck");
  assert.equal(stuck.retryAfterSeconds, null);
  assert.equal(stuck.freshAttemptAllowed, false);
  for (const result of [fresh, stuck]) {
    assert.notEqual(result.statusCode, 200);
    assert.equal(result.authorizationState.isPaymentEvidence, false);
  }
});

test("x402 auth-state v0.2: alreadyPaid, recovery settlement, identity consumption and conflicts keep their rules", () => {
  const already = BY_ID.get("already-paid-before-signing");
  assert.equal(already.statusCode, 200);
  assert.equal(already.reason, "already_paid_before_signing");
  assert.equal(already.freshAttemptAllowed, false);
  assert.equal(already.coverageProven, false);

  const recovery = BY_ID.get("recovery-names-settlement");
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
  assert.equal(landedFailed.notPaidBasis, "recovery_named_landed_failed");

  const hedera = BY_ID.get("hedera-rail-identity-consumed-at-consensus");
  assert.deepEqual(hedera.identityConsumption, identityConsumptionFor("hedera"));
  assert.equal(hedera.identityConsumption.rule, "consensus_txid");
  assert.equal(hedera.identityConsumption.cancelFreesIdentity, false);
  assert.equal(hedera.identityConsumption.feesChargedOnConsensus, true);
  assert.equal(hedera.statusCode, 409);
  assert.equal(identityConsumptionFor("evm").rule, "authorization_nonce");
  assert.equal(identityConsumptionFor("other").rule, "unknown_rail");

  const usedCanceled = BY_ID.get("used-and-canceled-events-conflict-holds");
  assert.equal(usedCanceled.verdict, "event_conflict_hold");
  assert.equal(usedCanceled.statusCode, 503);
  assert.deepEqual(usedCanceled.conflicts, ["used_and_canceled_events_both_present"]);
  assert.equal(usedCanceled.freshAttemptAllowed, false);
});

test("x402 auth-state v0.2: mutated expectation fails the packet and summary never allows a fresh signing inside the branch", () => {
  const mutated = clone(PACKET);
  mutated.vectors.find(
    (v) => v.id === "authorization-bit-true-read-absent-without-coverage-holds-at-60s",
  ).expected.statusCode = 402;
  const report = runPacket(mutated);
  assert.equal(report.failed, 1);
  assert.equal(report.passed, 18);
  assert.equal(authSummary(REPORT).neverEmitsCanStillBePaid, true);
  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
  const invalid = evaluateAuthState({ attempt: clone(ATTEMPT), decisionChainTime: "not-a-date" }, "bad");
  assert.equal(invalid.verdict, "invalid_evidence");
  assert.equal(invalid.statusCode, null);
  assert.equal(invalid.canStillBePaid, false);
});
