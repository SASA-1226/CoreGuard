#!/usr/bin/env node
/**
 * Regenerate spec/x402-bcn-pay-send-v0.2.json from the evaluator.
 * v0.2 keeps the 28 v0.1 vectors and adds two independent rows: MCP fetch path
 * payment_unconfirmed, and released-then-paid-as-new. The expected result of
 * every vector is the full evaluator output, frozen in the packet.
 * Run: node scripts/build-x402-bcn-pay-send-v02-packet.mjs
 */
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { canonicalJson, evaluateBcnPay, BCN_PACKET_ID_V02, BCN_SPEC } from "../packages/x402/bcn-pay-send.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const iso = (secondsFromBase) => new Date(Date.UTC(2026, 11, 27, 12, 0, 0) + secondsFromBase * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const HASH_A = "aa".repeat(32);
const HASH_B = "bb".repeat(32);
const NEG_TEXT = "Transaction does not exist (in main chain or memory pool) or does not belong to this wallet.";

function baseRow(id, extra = {}) {
  return {
    id,
    requestKey: `key-${id}`,
    invoiceId: `inv-${id}`,
    resource: "https://shop.example/item",
    amount: "10000000",
    status: "sending",
    createdAt: iso(0),
    sentAt: iso(2),
    preRecordedAt: iso(2),
    transactionHash: HASH_A,
    ...extra,
  };
}

const policy = { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600 };
const vector = (id, note, input) => ({ id, note, input });
const vectors = [
  vector("build-no-answer-fails", "No answer while no hash exists fails at once: nothing could have been broadcast.", {
    row: baseRow("build-no-answer-fails", { transactionHash: null, sentAt: null, preRecordedAt: null }),
    policy,
    events: [{ kind: "build_no_answer", at: iso(3) }],
  }),
  vector("broadcast-no-answer-holds", "No answer on the broadcast call with a pre-recorded hash holds.", {
    row: baseRow("broadcast-no-answer-holds"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
  }),
  vector("hash-recorded-before-broadcast", "Hash, fee and sent_at written before the broadcast is asked.", {
    row: baseRow("hash-recorded-before-broadcast"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.5) }],
  }),
  vector("hash-recorded-after-broadcast-rejected", "Pre-record written after the broadcast request is a violation.", {
    row: baseRow("hash-recorded-after-broadcast-rejected", { preRecordedAt: "2026-12-27T12:00:02.500Z" }),
    policy,
    events: [{ kind: "broadcast_no_answer", at: "2026-12-27T12:00:02.200Z" }],
  }),
  vector("release-code-plus-text", "Release needs code -5 AND the wallet's does-not-exist text after the wait.", {
    row: baseRow("release-code-plus-text"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("release-code-other-text-holds", "Code -5 with non-negative text holds; release reads text.", {
    row: baseRow("release-code-other-text-holds"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: "success" }],
  }),
  vector("release-other-code-holds", "Code with does-not-exist text but code != -5 holds.", {
    row: baseRow("release-other-code-holds"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -32000, text: NEG_TEXT }],
  }),
  vector("release-text-without-code-holds", "Text without a code never releases.", {
    row: baseRow("release-text-without-code-holds"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, text: NEG_TEXT }],
  }),
  vector("no-hash-age-out-599-holds", "No-hash row 599 seconds after approval is skipped, still held.", {
    row: baseRow("no-hash-age-out-599-holds", { transactionHash: null, sentAt: null, preRecordedAt: null, approvalAt: iso(100) }),
    policy,
    events: [{ kind: "status", at: iso(699), trigger: "reconcile", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("no-hash-age-out-600-fails", "No-hash row 600 seconds after approval fails without a wallet call.", {
    row: baseRow("no-hash-age-out-600-fails", { transactionHash: null, sentAt: null, preRecordedAt: null, approvalAt: iso(100) }),
    policy,
    events: [{ kind: "status", at: iso(700), trigger: "reconcile", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("boundary-1799-holds", "Negative answer at 1799 seconds after sent_at is pending, not released.", {
    row: baseRow("boundary-1799-holds"),
    policy,
    events: [{ kind: "status", at: iso(1801), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("boundary-1800-releases-inclusive", "Negative answer at 1800 seconds after sent_at releases: inclusive boundary.", {
    row: baseRow("boundary-1800-releases-inclusive"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("negative-before-wait-holds", "Clear negative at 0 seconds and 1790 seconds holds; 1802 releases.", {
    row: baseRow("negative-before-wait-holds"),
    policy,
    events: [
      { kind: "status", at: iso(2), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT },
      { kind: "status", at: iso(1792), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT },
      { kind: "status", at: iso(1804), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT },
    ],
  }),
  vector("same-and-other-key-same-row", "While held, same key and other key for same invoice return the existing row; refetch returns payment_unconfirmed.", {
    row: baseRow("same-and-other-key-same-row"),
    policy,
    events: [
      { kind: "broadcast_no_answer", at: iso(2.2) },
      { kind: "pay_same_key", at: iso(10) },
      { kind: "pay_other_key_same_invoice", at: iso(20) },
      { kind: "refetch_same_invoice", at: iso(30) },
    ],
  }),
  vector("released-row-keeps-hash-key-never-resends", "After release, same key returns the same failed row and nothing is sent.", {
    row: baseRow("released-row-keeps-hash-key-never-resends"),
    policy,
    events: [
      { kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT },
      { kind: "pay_same_key", at: iso(1803) },
    ],
  }),
  vector("trigger-automatic-never-releases", "An automatic trigger is printed and never releases.", {
    row: baseRow("trigger-automatic-never-releases"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "automatic", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("send-error-code-fails-text-ignored", "Broadcast error code fails at once; text is ignored on the send path.", {
    row: baseRow("send-error-code-fails-text-ignored"),
    policy,
    events: [{ kind: "broadcast_error_code", at: iso(2.2), errorCode: -32603, text: "success" }],
  }),
  vector("reconcile-trigger-qualifies", "Owner reconcile is the third qualifying trigger.", {
    row: baseRow("reconcile-trigger-qualifies"),
    policy,
    events: [{ kind: "status", at: iso(1802), trigger: "reconcile", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT }],
  }),
  vector("proposal-same-key-offer", "Same key while held returns the same row.", {
    row: baseRow("proposal-same-key-offer"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "same_key_offer" },
  }),
  vector("proposal-same-invoice-other-key-pay", "Other key for same invoice returns the same row while held.", {
    row: baseRow("proposal-same-invoice-other-key-pay"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "same_invoice_other_key_pay" },
  }),
  vector("proposal-same-invoice-other-key-fetch", "x402 fetch for same invoice returns payment_unconfirmed.", {
    row: baseRow("proposal-same-invoice-other-key-fetch"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "same_invoice_other_key_fetch" },
  }),
  vector("proposal-x402-new-offer-with-proof", "A different request to the same resource with transaction-proof is a separate purchase.", {
    row: baseRow("proposal-x402-new-offer-with-proof"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "x402_new_offer_same_resource_with_proof" },
  }),
  vector("proposal-repeat-invoice-same-key", "Caller-set repeat_invoice never beats the same key.", {
    row: baseRow("proposal-repeat-invoice-same-key"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "plain_pay_repeat_invoice_same_key", repeatInvoice: true, ownerLimitsOk: true },
  }),
  vector("proposal-repeat-invoice-other-key", "Caller-set repeat_invoice on plain pay allows a new invoice attempt when owner limits pass.", {
    row: baseRow("proposal-repeat-invoice-other-key"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "plain_pay_repeat_invoice_other_key", repeatInvoice: true, ownerLimitsOk: true },
  }),
  vector("proposal-repeat-invoice-owner-limits", "repeat_invoice does not bypass owner limits.", {
    row: baseRow("proposal-repeat-invoice-owner-limits"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "plain_pay_repeat_invoice_other_key", repeatInvoice: true, ownerLimitsOk: false },
  }),
  vector("proposal-repeat-invoice-flag-missing", "Without the caller-set flag, other key same invoice returns the same row.", {
    row: baseRow("proposal-repeat-invoice-flag-missing"),
    policy,
    events: [{ kind: "broadcast_no_answer", at: iso(2.2) }],
    proposedPayment: { kind: "plain_pay_repeat_invoice_other_key", repeatInvoice: false, ownerLimitsOk: true },
  }),
  vector("captured-A-broadcast-lost-answer-sent", "Captured row A: broadcast went out, answer lost, held, first status ask found it sent.", {
    row: {
      id: "pa_671413db80d2",
      requestKey: "live-A-1",
      invoiceId: "inv-captured-A",
      resource: "https://shop.example/item",
      amount: "10000000",
      status: "sending",
      createdAt: 1798384673.9774997,
      sentAt: 1798384674.5161643,
      preRecordedAt: 1798384674.5161643,
      transactionHash: "da209d78cbc162d09137feb1806c36be01d86a54c649bdecf35a4e8aad99e38a",
      fee: "213000",
    },
    policy,
    events: [
      { kind: "broadcast_no_answer", at: 1798384674.52 },
      { kind: "pay_same_key", at: 1798384674.6 },
      { kind: "pay_other_key_same_invoice", at: 1798384674.7 },
      { kind: "status", at: 1798384675.0, trigger: "status_ask", result: "sent", transactionHash: "da209d78cbc162d09137feb1806c36be01d86a54c649bdecf35a4e8aad99e38a" },
    ],
  }),
  vector("captured-B-broadcast-never-reached-released", "Captured row B: negative answer at 0 and 1790 holds, at 1802 releases; released row keeps hash and key, never resends.", {
    row: {
      id: "pa_c629435a15ef",
      requestKey: "live-B-1",
      invoiceId: "inv-captured-B",
      resource: "https://shop.example/item",
      amount: "10000000",
      status: "sending",
      createdAt: "2026-12-27T15:49:01Z",
      sentAt: "2026-12-27T15:49:02Z",
      preRecordedAt: "2026-12-27T15:49:02Z",
      transactionHash: "051335ba6fcfd48042ce85b584f5329449d9f571612e72ffd89030d6d1cac9ae",
      fee: "213000",
    },
    policy,
    events: [
      { kind: "status", at: "2026-12-27T15:49:02Z", trigger: "status_ask", result: "not_found", transactionHash: "051335ba6fcfd48042ce85b584f5329449d9f571612e72ffd89030d6d1cac9ae", errorCode: -5, text: NEG_TEXT },
      { kind: "status", at: "2026-12-27T16:18:52Z", trigger: "status_ask", result: "not_found", transactionHash: "051335ba6fcfd48042ce85b584f5329449d9f571612e72ffd89030d6d1cac9ae", errorCode: -5, text: NEG_TEXT },
      { kind: "status", at: "2026-12-27T16:19:04Z", trigger: "status_ask", result: "not_found", transactionHash: "051335ba6fcfd48042ce85b584f5329449d9f571612e72ffd89030d6d1cac9ae", errorCode: -5, text: NEG_TEXT },
      { kind: "pay_same_key", at: "2026-12-27T16:19:05Z" },
    ],
  }),
  vector("mcp-fetch-path-payment-unconfirmed", "Independent v0.2 row: MCP bcn_fetch path on a held row runs reconcile and the row stays sending; callerView payment_unconfirmed, no second payment, amount stays counted, deciding trigger refetch.", {
    row: baseRow("mcp-fetch-path-payment-unconfirmed"),
    policy,
    events: [
      { kind: "broadcast_no_answer", at: iso(2.2) },
      { kind: "mcp_fetch_path", at: iso(30) },
    ],
  }),
  vector("released-then-paid-as-new", "Independent v0.2 row: after release at 1802 seconds, same key still returns the same failed row with nothing sent, while proposedPayment new_key_new_payment is allowed as a separate payment; old row keeps hash and key.", {
    row: baseRow("released-then-paid-as-new"),
    policy,
    events: [
      { kind: "status", at: iso(1802), trigger: "status_ask", result: "not_found", transactionHash: HASH_A, errorCode: -5, text: NEG_TEXT },
      { kind: "pay_same_key", at: iso(1803) },
    ],
    proposedPayment: { kind: "new_key_new_payment" },
  }),
];

const frozen = vectors.map((v) => ({ ...v, expected: evaluateBcnPay(v.input) }));
const packet = {
  packetId: BCN_PACKET_ID_V02,
  spec: BCN_SPEC,
  supersedes: "x402-bcn-pay-send-v0.1",
  title: "bcn_pay two-call wallet rows and captured A/B replay, with independent MCP fetch path and released-then-paid-as-new rows",
  boundary: "Offline row-shape grader. Caller-supplied and published captured row data only; no wallet, node, chain lookup, automatic check or payment. VERIFIED != SAFE; PASS != SAFE.",
  policy: { minReleaseWaitSeconds: 1800, noHashAgeOutSeconds: 600, boundaryInclusive: true, releaseRequiresErrorCode: -5, releaseRequiresTextIncludes: "does not exist", sendPathTextIgnored: true },
  vectors: frozen,
};
const path = join(REPO, "spec", "x402-bcn-pay-send-v0.2.json");
writeFileSync(path, JSON.stringify(packet, null, 2) + "\n", "utf8");
process.stdout.write(`wrote ${path} with ${vectors.length} vectors; digest=${canonicalJson(packet).length} chars\n`);
