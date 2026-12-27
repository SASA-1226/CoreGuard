import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BCN_SPEC,
  BCN_PACKET_ID,
  BCN_CHECK_TRIGGERS,
  BCN_TRUST_SCOPE,
  evaluateBcnPay,
  replayCapturedBcnRows,
  runBcnPacket,
  canonicalJson,
} from "../../packages/x402/bcn-pay-send.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-bcn-pay-send-v0.1.json");
const CAPTURED_PATH = join(REPO, "spec", "x402-bcn-pay-send-captured-rows.json");
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const CAPTURED = JSON.parse(readFileSync(CAPTURED_PATH, "utf8"));
const REPORT_SHA256 = "362de83b34f344b10da58ebb6d4a34cacdb8017156bad447f2dc3e69d2831942";
const REPORT_BYTES = 72441;
const NEG_TEXT = "Transaction does not exist (in main chain or memory pool) or does not belong to this wallet.";
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const at = (seconds) => new Date(Date.UTC(2026, 11, 27, 12, 0, 0) + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

function row(extra = {}) {
  return {
    id: "row-test",
    requestKey: "key-test",
    invoiceId: "inv-test",
    resource: "https://shop.example/item",
    amount: "10000000",
    status: "sending",
    createdAt: at(0),
    sentAt: at(2),
    preRecordedAt: at(2),
    transactionHash: "aa".repeat(32),
    ...extra,
  };
}

test("bcn-pay packet: 28/28 vectors pass with the frozen canonical report", () => {
  assert.equal(PACKET.packetId, BCN_PACKET_ID);
  assert.equal(PACKET.spec, BCN_SPEC);
  assert.equal(PACKET.vectors.length, 28);
  const report = runBcnPacket(PACKET);
  assert.equal(report.passed, 28);
  assert.equal(report.failed, 0);
  const line = canonicalJson(report) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(sha256(line), REPORT_SHA256);
});

test("bcn-pay captured rows: A reconciles sent, B releases at 1802 after holding at 0 and 1790", () => {
  const replay = replayCapturedBcnRows(CAPTURED);
  assert.equal(replay.rows.length, 2);
  const a = replay.rows.find((r) => r.capture_id === "A").result;
  assert.equal(a.verdict, "reconciled_sent");
  assert.equal(a.reservationStatus, "sent");
  assert.equal(a.rowId, "pa_671413db80d2");
  assert.equal(a.transactionHash, "da209d78cbc162d09137feb1806c36be01d86a54c649bdecf35a4e8aad99e38a");
  assert.equal(a.amountCountedInRollingLimit, true);
  assert.equal(a.callerView, "sent");
  const aViews = a.steps.filter((s) => s.callerView).map((s) => s.callerView);
  assert.ok(aViews.includes("same_row_returned_no_send"));
  assert.ok(aViews.includes("same_row_returned_with_note_no_send"));

  const b = replay.rows.find((r) => r.capture_id === "B").result;
  assert.equal(b.verdict, "released_after_negative_answer_and_wait");
  assert.equal(b.reservationStatus, "released");
  assert.equal(b.rowId, "pa_c629435a15ef");
  assert.equal(b.rowStatus, "failed");
  assert.equal(b.transactionHash, "051335ba6fcfd48042ce85b584f5329449d9f571612e72ffd89030d6d1cac9ae");
  assert.equal(b.rowKeepsHashAfterRelease, true);
  assert.equal(b.rowKeepsKeyAfterRelease, true);
  assert.equal(b.sentAtClearedAfterRelease, true);
  assert.equal(b.sentAt, null);
  assert.equal(b.amountCountedInRollingLimit, false);
  assert.equal(b.sameKeyResendAllowed, false);
  assert.equal(b.callerView, "same_failed_row_returned_no_send");
  const statusSteps = b.steps.filter((s) => s.kind === "status");
  assert.deepEqual(statusSteps.map((s) => s.verdict), ["release_pending_next_check", "release_pending_next_check", "released_after_negative_answer_and_wait"]);
  assert.deepEqual(statusSteps.map((s) => s.waitElapsedSeconds), [0, 1790, 1802]);
  assert.equal(replay.limits.length, 9);
  assert.equal(replay.withheld.length, 4);
});

test("bcn-pay phase split: build no answer fails at once, broadcast no answer with hash holds", () => {
  const build = evaluateBcnPay({
    row: row({ transactionHash: null, sentAt: null, preRecordedAt: null }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "build_no_answer", at: at(3) }],
  });
  assert.equal(build.verdict, "failed_build_no_answer");
  assert.equal(build.reservationStatus, "failed");
  assert.equal(build.amountCountedInRollingLimit, false);
  assert.equal(build.newPaymentAllowed, true);

  const broadcast = evaluateBcnPay({
    row: row(),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "broadcast_no_answer", at: at(2.2) }],
  });
  assert.equal(broadcast.verdict, "held_sending");
  assert.equal(broadcast.reservationStatus, "held");
  assert.equal(broadcast.amountCountedInRollingLimit, true);
  assert.equal(broadcast.newPaymentAllowed, false);

  const noHashBroadcast = evaluateBcnPay({
    row: row({ transactionHash: null, sentAt: null, preRecordedAt: null }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "broadcast_no_answer", at: at(3) }],
  });
  assert.equal(noHashBroadcast.verdict, "failed_build_no_answer");
  assert.equal(noHashBroadcast.holdCause, "no_hash_before_broadcast");
});

test("bcn-pay pre-record must land before the broadcast request", () => {
  const valid = evaluateBcnPay({
    row: row({ preRecordedAt: at(2), sentAt: at(2) }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "broadcast_no_answer", at: "2026-12-27T12:00:02.500Z" }],
  });
  assert.equal(valid.verdict, "held_sending");
  const afterBroadcast = evaluateBcnPay({
    row: row({ preRecordedAt: "2026-12-27T12:00:02.500Z", sentAt: at(2) }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "broadcast_no_answer", at: "2026-12-27T12:00:02.200Z" }],
  });
  assert.equal(afterBroadcast.verdict, "pre_record_violation");
  assert.equal(afterBroadcast.holdCause, "pre_record_after_broadcast_request");
  assert.equal(afterBroadcast.amountCountedInRollingLimit, true);
});

test("bcn-pay wait is from sent_at and 1800 is inclusive; negative before wait holds", () => {
  const base = {
    row: row(),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
  };
  const at1799 = evaluateBcnPay({ ...base, events: [{ kind: "status", at: at(1801), trigger: "status_ask", result: "not_found", transactionHash: "aa".repeat(32), errorCode: -5, text: NEG_TEXT }] });
  assert.equal(at1799.verdict, "release_pending_next_check");
  assert.equal(at1799.waitElapsedSeconds, 1799);
  assert.equal(at1799.earliestReleaseCheckAt, "2026-12-27T12:30:02Z");
  assert.equal(at1799.newPaymentAllowed, false);

  const at1800 = evaluateBcnPay({ ...base, events: [{ kind: "status", at: at(1802), trigger: "status_ask", result: "not_found", transactionHash: "aa".repeat(32), errorCode: -5, text: NEG_TEXT }] });
  assert.equal(at1800.verdict, "released_after_negative_answer_and_wait");
  assert.equal(at1800.waitElapsedSeconds, 1800);
  assert.equal(at1800.boundaryInclusive, true);
  assert.equal(at1800.newPaymentAllowed, true);

  const early = evaluateBcnPay({ ...base, events: [{ kind: "status", at: at(2), trigger: "status_ask", result: "not_found", transactionHash: "aa".repeat(32), errorCode: -5, text: NEG_TEXT }] });
  assert.equal(early.verdict, "release_pending_next_check");
  assert.equal(early.waitElapsedSeconds, 0);
  assert.equal(early.amountCountedInRollingLimit, true);
});

test("bcn-pay release path reads code -5 plus does-not-exist text; send path ignores text", () => {
  const base = { row: row(), policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 } };
  const ev = (extra) => evaluateBcnPay({
    ...base,
    events: [{ kind: "status", at: at(1802), trigger: "status_ask", result: "not_found", transactionHash: "aa".repeat(32), ...extra }],
  });
  assert.equal(ev({ errorCode: -5, text: NEG_TEXT }).verdict, "released_after_negative_answer_and_wait");
  const otherText = ev({ errorCode: -5, text: "success" });
  assert.equal(otherText.verdict, "held_sending");
  assert.equal(otherText.steps[0].reason, "release_text_does_not_match_negative_answer");
  assert.equal(ev({ errorCode: -32000, text: NEG_TEXT }).steps[0].reason, "release_requires_code_minus_5");
  const noCode = ev({ text: NEG_TEXT });
  assert.equal(noCode.verdict, "held_sending");
  assert.equal(noCode.steps[0].reason, "error_text_without_code_not_failure");

  const sendA = evaluateBcnPay({
    ...base,
    events: [{ kind: "broadcast_error_code", at: at(2.2), errorCode: -32603, text: "Error while serializing binary object of type 'Transaction'" }],
  });
  const sendB = evaluateBcnPay({
    ...base,
    events: [{ kind: "broadcast_error_code", at: at(2.2), errorCode: -32603, text: "success" }],
  });
  assert.equal(sendA.verdict, "failed_wallet_error_code");
  assert.deepEqual(sendA, sendB);
  assert.equal(sendA.textPolicy.sendPathTextIgnored, true);
  assert.equal(sendA.textPolicy.releaseReadsErrorText, true);
});

test("bcn-pay no-hash age-out is 600 seconds from approval or creation; younger rows are skipped", () => {
  const base = {
    row: row({ transactionHash: null, sentAt: null, preRecordedAt: null, approvalAt: at(100) }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
  };
  const young = evaluateBcnPay({ ...base, events: [{ kind: "status", at: at(699), trigger: "reconcile", result: "not_found" }] });
  assert.equal(young.verdict, "held_sending");
  assert.equal(young.noHashAgeSeconds, 599);
  assert.equal(young.amountCountedInRollingLimit, true);
  const old = evaluateBcnPay({ ...base, events: [{ kind: "status", at: at(700), trigger: "reconcile", result: "not_found" }] });
  assert.equal(old.verdict, "failed_interrupted_before_build");
  assert.equal(old.holdCause, "no_hash_age_out");
  assert.equal(old.noHashAgeSeconds, 600);
  assert.equal(old.amountCountedInRollingLimit, false);
  const fromCreation = evaluateBcnPay({
    row: row({ transactionHash: null, sentAt: null, preRecordedAt: null, createdAt: at(0) }),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "status", at: at(600), trigger: "status_ask", result: "not_found" }],
  });
  assert.equal(fromCreation.verdict, "failed_interrupted_before_build");
});

test("bcn-pay same key and other key same invoice return the same row; repeat_invoice is caller-set", () => {
  const base = { row: row(), policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 } };
  const held = evaluateBcnPay({
    ...base,
    events: [
      { kind: "broadcast_no_answer", at: at(2.2) },
      { kind: "pay_same_key", at: at(10) },
      { kind: "pay_other_key_same_invoice", at: at(20) },
      { kind: "refetch_same_invoice", at: at(30) },
    ],
  });
  assert.equal(held.verdict, "held_sending");
  assert.equal(held.callerView, "payment_unconfirmed");
  assert.equal(held.check.checkRunOnPayAgain, false);
  assert.equal(held.check.automatic, false);
  assert.equal(held.steps.find((s) => s.kind === "pay_same_key").callerView, "same_row_returned_no_send");
  assert.equal(held.steps.find((s) => s.kind === "pay_other_key_same_invoice").callerView, "same_row_returned_with_note_no_send");

  const proposals = {
    "same_key_offer": [false, "same_key_returns_same_row_no_send"],
    "same_invoice_other_key_pay": [false, "other_key_same_invoice_returns_same_row_no_send"],
    "same_invoice_other_key_fetch": [false, "x402_fetch_returns_payment_unconfirmed_same_row"],
    "x402_new_offer_same_resource_with_proof": [true, "transaction_proof_makes_separate_purchase"],
    "plain_pay_repeat_invoice_same_key": [false, "same_key_still_wins_over_repeat_invoice"],
    "plain_pay_repeat_invoice_other_key": [true, "caller_set_repeat_invoice_override"],
  };
  for (const [kind, [allowed, reason]] of Object.entries(proposals)) {
    const res = evaluateBcnPay({
      ...base,
      events: [{ kind: "broadcast_no_answer", at: at(2.2) }],
      proposedPayment: { kind, repeatInvoice: true, ownerLimitsOk: true },
    });
    assert.equal(res.proposedPayment.allowed, allowed, kind);
    assert.equal(res.proposedPayment.reason, reason, kind);
    assert.equal(res.verdict, "held_sending");
  }
  const limits = evaluateBcnPay({
    ...base,
    events: [{ kind: "broadcast_no_answer", at: at(2.2) }],
    proposedPayment: { kind: "plain_pay_repeat_invoice_other_key", repeatInvoice: true, ownerLimitsOk: false },
  });
  assert.equal(limits.proposedPayment.allowed, false);
  assert.equal(limits.proposedPayment.reason, "owner_limits_still_apply");
});

test("bcn-pay triggers: three named triggers, automatic and pay-again never release; trust scope on every row", () => {
  assert.deepEqual([...BCN_CHECK_TRIGGERS], ["status_ask", "refetch", "reconcile"]);
  const base = { row: row(), policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 } };
  const auto = evaluateBcnPay({
    ...base,
    events: [{ kind: "status", at: at(1802), trigger: "automatic", result: "not_found", transactionHash: "aa".repeat(32), errorCode: -5, text: NEG_TEXT }],
  });
  assert.equal(auto.verdict, "held_sending");
  assert.equal(auto.check.decidingTrigger, "automatic");
  assert.equal(auto.check.automatic, false);
  const reconcile = evaluateBcnPay({
    ...base,
    events: [{ kind: "status", at: at(1802), trigger: "reconcile", result: "not_found", transactionHash: "aa".repeat(32), errorCode: -5, text: NEG_TEXT }],
  });
  assert.equal(reconcile.verdict, "released_after_negative_answer_and_wait");
  assert.equal(reconcile.check.decidingTrigger, "reconcile");
  for (const vector of PACKET.vectors) {
    const result = vector.expected;
    assert.equal(result.spec, BCN_SPEC);
    assert.deepEqual(result.trustScope, { ...BCN_TRUST_SCOPE });
    assert.equal(result.boundary, "Caller-supplied or published captured row data only. No wallet, node, chain lookup, automatic check or payment. Release trusts the buyer's wallet and reads code -5 plus the wallet's 'does not exist' text; the send path ignores text. Wait is from sent_at and 1800 is inclusive. No-hash age-out is 600 seconds from approval (or creation). VERIFIED != SAFE; PASS != SAFE.");
    assert.equal(result.textPolicy.sendPathTextIgnored, true);
    assert.equal(result.textPolicy.releaseReadsErrorText, true);
    assert.equal(result.policy === undefined, true);
  }
});
