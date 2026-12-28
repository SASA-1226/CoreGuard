import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BCN_SPEC,
  BCN_PACKET_ID,
  BCN_PACKET_ID_V02,
  BCN_TRUST_SCOPE,
  evaluateBcnPay,
  runBcnPacket,
  canonicalJson,
} from "../../packages/x402/bcn-pay-send.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_V01_PATH = join(REPO, "spec", "x402-bcn-pay-send-v0.1.json");
const PACKET_V02_PATH = join(REPO, "spec", "x402-bcn-pay-send-v0.2.json");
const PACKET_V01_TEXT = readFileSync(PACKET_V01_PATH, "utf8");
const PACKET_V02_TEXT = readFileSync(PACKET_V02_PATH, "utf8");
const PACKET_V01 = JSON.parse(PACKET_V01_TEXT);
const PACKET_V02 = JSON.parse(PACKET_V02_TEXT);
const V02_REPORT_BYTES = 78000;
const V02_REPORT_SHA256 = "58825cde92259bb8babd05abf1191f86abb325ef0997e1c8dc90478244d89e8e";
const V02_PACKET_BYTES = 140215;
const V02_PACKET_SHA256 = "d7b6fdbbab5a45a64ec8c667d2680e2b2c6e11d13fe8b6916dd745015180a8a8";
const V01_REPORT_BYTES = 72441;
const V01_REPORT_SHA256 = "362de83b34f344b10da58ebb6d4a34cacdb8017156bad447f2dc3e69d2831942";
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

test("bcn-pay v0.2: packet has 30/30 vectors with independent MCP fetch path and released-then-paid-as-new rows, v0.1 stays frozen", () => {
  assert.equal(PACKET_V01.packetId, BCN_PACKET_ID);
  assert.equal(PACKET_V02.packetId, BCN_PACKET_ID_V02);
  assert.equal(PACKET_V02.spec, BCN_SPEC);
  assert.equal(PACKET_V02.supersedes, "x402-bcn-pay-send-v0.1");
  assert.equal(PACKET_V02.vectors.length, 30);
  assert.equal(PACKET_V01.vectors.length, 28);
  assert.ok(PACKET_V02.vectors.find((v) => v.id === "mcp-fetch-path-payment-unconfirmed"));
  assert.ok(PACKET_V02.vectors.find((v) => v.id === "released-then-paid-as-new"));

  const reportV02 = runBcnPacket(PACKET_V02);
  assert.equal(reportV02.passed, 30);
  assert.equal(reportV02.failed, 0);
  const lineV02 = canonicalJson(reportV02) + "\n";
  assert.equal(Buffer.byteLength(lineV02, "utf8"), V02_REPORT_BYTES);
  assert.equal(sha256(lineV02), V02_REPORT_SHA256);
  assert.equal(Buffer.byteLength(PACKET_V02_TEXT, "utf8"), V02_PACKET_BYTES);
  assert.equal(sha256(PACKET_V02_TEXT), V02_PACKET_SHA256);

  const reportV01 = runBcnPacket(PACKET_V01);
  assert.equal(reportV01.passed, 28);
  assert.equal(reportV01.failed, 0);
  const lineV01 = canonicalJson(reportV01) + "\n";
  assert.equal(Buffer.byteLength(lineV01, "utf8"), V01_REPORT_BYTES);
  assert.equal(sha256(lineV01), V01_REPORT_SHA256);

  for (const vector of PACKET_V02.vectors) {
    const result = vector.expected;
    assert.equal(result.spec, BCN_SPEC);
    assert.deepEqual(result.trustScope, { ...BCN_TRUST_SCOPE });
    assert.equal(result.textPolicy.sendPathTextIgnored, true);
    assert.equal(result.textPolicy.releaseReadsErrorText, true);
  }
});

test("bcn-pay v0.2 independent row: MCP fetch path on a held row returns payment_unconfirmed with no second payment", () => {
  const vector = PACKET_V02.vectors.find((v) => v.id === "mcp-fetch-path-payment-unconfirmed");
  assert.deepEqual(vector.input.events.map((e) => e.kind), ["broadcast_no_answer", "mcp_fetch_path"]);
  const result = vector.expected;
  assert.equal(result.verdict, "held_sending");
  assert.equal(result.reservationStatus, "held");
  assert.equal(result.reservationReleased, false);
  assert.equal(result.rowStatus, "sending");
  assert.equal(result.callerView, "payment_unconfirmed");
  assert.equal(result.newPaymentAllowed, false);
  assert.equal(result.sameKeyResendAllowed, false);
  assert.equal(result.amountCountedInRollingLimit, true);
  assert.equal(result.transactionHash, "aa".repeat(32));
  assert.equal(result.sentAt, at(2));
  assert.equal(result.check.decidingTrigger, "refetch");
  assert.equal(result.check.decidingCheckAt, at(30));
  assert.equal(result.check.automatic, false);
  assert.equal(result.check.checkRunOnPayAgain, false);
  const fetchStep = result.steps.find((s) => s.kind === "mcp_fetch_path");
  assert.equal(fetchStep.verdict, "held_sending");
  assert.equal(fetchStep.callerView, "payment_unconfirmed");
  assert.equal(fetchStep.reason, "mcp_fetch_path_returns_payment_unconfirmed_no_send");

  const direct = evaluateBcnPay({
    row: row(),
    policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 },
    events: [{ kind: "mcp_fetch_path", at: at(30) }],
  });
  assert.equal(direct.verdict, "held_sending");
  assert.equal(direct.callerView, "payment_unconfirmed");
  assert.equal(direct.newPaymentAllowed, false);
  assert.equal(direct.amountCountedInRollingLimit, true);
});

test("bcn-pay v0.2 independent row: released-then-paid-as-new allows a new payment while same key never resends", () => {
  const vector = PACKET_V02.vectors.find((v) => v.id === "released-then-paid-as-new");
  assert.equal(vector.input.proposedPayment.kind, "new_key_new_payment");
  const result = vector.expected;
  assert.equal(result.verdict, "released_after_negative_answer_and_wait");
  assert.equal(result.reservationStatus, "released");
  assert.equal(result.reservationReleased, true);
  assert.equal(result.rowStatus, "failed");
  assert.equal(result.newPaymentAllowed, true);
  assert.equal(result.sameKeyResendAllowed, false);
  assert.equal(result.rowKeepsHashAfterRelease, true);
  assert.equal(result.rowKeepsKeyAfterRelease, true);
  assert.equal(result.sentAtClearedAfterRelease, true);
  assert.equal(result.sentAt, null);
  assert.equal(result.amountCountedInRollingLimit, false);
  assert.equal(result.callerView, "same_failed_row_returned_no_send");
  assert.equal(result.transactionHash, "aa".repeat(32));
  assert.deepEqual(result.proposedPayment, {
    kind: "new_key_new_payment",
    allowed: true,
    reason: "new_key_new_payment",
    sameRow: false,
  });
  assert.equal(result.steps[0].verdict, "released_after_negative_answer_and_wait");
  assert.equal(result.steps[0].waitElapsedSeconds, 1800);
  assert.equal(result.steps[1].kind, "pay_same_key");
  assert.equal(result.steps[1].skipped, true);
  assert.equal(result.steps[1].reason, "row_terminal_same_row_returned_no_send");
});

test("bcn-pay v0.2: new_key_new_payment is blocked while held and allowed after release; MCP fetch after release returns failed", () => {
  const base = { row: row(), policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 } };
  const held = evaluateBcnPay({
    ...base,
    events: [{ kind: "broadcast_no_answer", at: at(2.2) }],
    proposedPayment: { kind: "new_key_new_payment" },
  });
  assert.equal(held.verdict, "held_sending");
  assert.equal(held.newPaymentAllowed, false);
  assert.deepEqual(held.proposedPayment, {
    kind: "new_key_new_payment",
    allowed: false,
    reason: "new_key_new_payment_blocked_while_held",
    sameRow: false,
  });

  const released = evaluateBcnPay({
    ...base,
    events: [
      {
        kind: "status",
        at: at(1802),
        trigger: "status_ask",
        result: "not_found",
        transactionHash: "aa".repeat(32),
        errorCode: -5,
        text: NEG_TEXT,
      },
    ],
    proposedPayment: { kind: "new_key_new_payment" },
  });
  assert.equal(released.verdict, "released_after_negative_answer_and_wait");
  assert.equal(released.newPaymentAllowed, true);
  assert.equal(released.proposedPayment.allowed, true);

  const fetchAfterRelease = evaluateBcnPay({
    ...base,
    events: [
      {
        kind: "status",
        at: at(1802),
        trigger: "status_ask",
        result: "not_found",
        transactionHash: "aa".repeat(32),
        errorCode: -5,
        text: NEG_TEXT,
      },
      { kind: "mcp_fetch_path", at: at(1810) },
    ],
  });
  assert.equal(fetchAfterRelease.verdict, "released_after_negative_answer_and_wait");
  assert.equal(fetchAfterRelease.rowStatus, "failed");
  assert.equal(fetchAfterRelease.callerView, "failed");
  const fetchStep = fetchAfterRelease.steps.find((s) => s.kind === "mcp_fetch_path");
  assert.equal(fetchStep.skipped, true);
  assert.equal(fetchStep.reason, "row_terminal_mcp_fetch_path_existing_row_returned");
  assert.equal(fetchStep.callerView, "failed");
  assert.equal(fetchAfterRelease.sameKeyResendAllowed, false);
});

test("bcn-pay v0.2: mutated new row expectation fails the packet", () => {
  const mutated = clone(PACKET_V02);
  mutated.vectors.find((v) => v.id === "mcp-fetch-path-payment-unconfirmed").expected.callerView = "sent";
  const report = runBcnPacket(mutated);
  assert.equal(report.failed, 1);
  assert.equal(report.passed, 29);
});
