#!/usr/bin/env node
/**
 * wallet-send-hold.mjs -- CG-X402-WALLET-SEND/1, packet cut v0.1.
 *
 * Buyer-wallet send hold and release rule for x402 issue #4253, from the
 * Bytecoin bcn-pay data point where the payer's own wallet broadcasts the
 * transaction and the interrupted call is the wallet, not /settle.
 *
 * What it grades: a pre-recorded payment row plus caller-supplied wallet
 * events. Unknown holds the reservation. Immediate failure needs a structured
 * wallet error code; error text without a code is never failure. Release needs
 * a negative answer ("does not exist") about the exact pre-recorded
 * transaction hash, from a status ask or a same-resource refetch, after the
 * policy wait (30 minutes in bcn-pay). Silence, "sent", unclear answers,
 * wrong-transaction lookups and automatic triggers never release.
 *
 * Printed beside every row: the check trigger, automaticCheck: false, the
 * trust scope (release trusts the buyer's own wallet; no chain or second-node
 * check; a restored old wallet could falsely deny a sent transaction), and
 * whether the amount is still counted in the rolling limit.
 *
 * What this is NOT: a wallet, signer, node, chain client, scheduler, durable
 * ledger or safety proof. Evidence is caller-supplied. It makes no network
 * call and stores nothing. VERIFIED != SAFE.
 *
 * Usage:
 *   node packages/x402/wallet-send-hold.mjs --packet spec/x402-wallet-send-hold-v0.1.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-WALLET-SEND/1";
export const PACKET_ID = "x402-wallet-send-hold-v0.1";
export const CHECK_TRIGGERS = Object.freeze(["status_ask", "refetch"]);
export const TRUST_SCOPE = Object.freeze({
  releaseAuthority: "buyer_wallet",
  chainCheck: false,
  secondNodeCheck: false,
  restoredWalletCouldFalselyDenySentTransaction: true,
});
export const BOUNDARY =
  "Caller-supplied wallet events only. No wallet, node, chain lookup, automatic check or payment. Release trusts the buyer's own wallet; a restored old wallet could deny a transaction that did go out. A held row keeps the amount counted in the rolling limit. VERIFIED != SAFE; PASS != SAFE.";

export const EVENT_KINDS = Object.freeze(["error_code", "no_answer", "sent", "unclear", "error_text_only", "not_found"]);
export const PROPOSAL_KINDS = Object.freeze([
  "same_offer_same_key",
  "same_invoice_other_key_x402",
  "same_invoice_explicit_owner_repay",
  "new_offer_same_resource_x402",
  "new_offer_different_resource",
]);

const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const HASH_RE = /^[0-9a-fA-F]{64}$/;
const DIGITS_RE = /^\d+$/;
const RELEASED_STATES = Object.freeze(["released_on_error_code", "released_after_negative_answer_and_wait"]);
const HOLD_STATES = Object.freeze(["held_sending", "release_pending_next_check"]);

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (value === undefined) return "null";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function sha256Hex(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}

function parseIsoSeconds(text) {
  if (typeof text !== "string") return null;
  const m = ISO_RE.exec(text);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (year < 1970) return null;
  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  if (
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() + 1 !== month ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    return null;
  }
  return Math.floor(ms / 1000);
}

function formatIsoSeconds(seconds) {
  return new Date(seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function baseResult() {
  return {
    spec: SPEC,
    verdict: "input_invalid",
    reservationStatus: "none",
    newPaymentAllowed: false,
    holdCause: "input_malformed",
    reason: "attempt_malformed",
    issues: [],
    purchaseId: null,
    transactionHash: null,
    attemptAt: null,
    earliestReleaseCheckAt: null,
    minReleaseWaitSeconds: null,
    waitElapsedSeconds: null,
    decidingEvent: null,
    eventCount: 0,
    textIgnored: true,
    amountCountedInRollingLimit: false,
    check: { triggers: [...CHECK_TRIGGERS], automatic: false, decidingTrigger: null, decidingCheckAt: null },
    trustScope: { ...TRUST_SCOPE },
    proposedPayment: null,
    boundary: BOUNDARY,
  };
}

function eventOut(ev) {
  if (!ev) return null;
  return {
    kind: ev.kind,
    at: ev.at,
    trigger: ev.trigger ?? null,
    errorCode: ev.errorCode ?? null,
    transactionHash: ev.transactionHash ?? null,
  };
}

function decideProposal(state, kind) {
  if (RELEASED_STATES.includes(state)) {
    return {
      kind,
      allowed: true,
      reason: "reservation_released_new_payment_allowed",
      explicitOwnerRepay: kind === "same_invoice_explicit_owner_repay",
    };
  }
  if (!HOLD_STATES.includes(state)) {
    return { kind, allowed: false, reason: "record_not_valid", explicitOwnerRepay: false };
  }
  const rules = {
    same_offer_same_key: [false, "same_key_returns_same_row"],
    same_invoice_other_key_x402: [false, "x402_fetch_never_repays_same_invoice"],
    same_invoice_explicit_owner_repay: [true, "explicit_owner_repay_same_invoice_allowed"],
    new_offer_same_resource_x402: [false, "x402_resource_hold_while_unconfirmed"],
    new_offer_different_resource: [true, "outside_hold_scope_different_resource"],
  };
  const [allowed, reason] = rules[kind];
  return { kind, allowed, reason, explicitOwnerRepay: kind === "same_invoice_explicit_owner_repay" };
}

/**
 * evaluateWalletSend -- grade one caller-supplied wallet-send record.
 * Input: { attempt, policy, walletEvents, proposedPayment? }.
 */
export function evaluateWalletSend(input = {}) {
  const base = baseResult();
  if (!isObject(input)) {
    return { ...base, issues: ["INPUT_NOT_OBJECT"] };
  }

  const attempt = isObject(input.attempt) ? input.attempt : null;
  const attemptIssues = [];
  if (!attempt) {
    attemptIssues.push("ATTEMPT_NOT_OBJECT");
  } else {
    for (const field of ["purchaseId", "offerId", "invoiceId", "resource", "destination"]) {
      if (!nonEmpty(attempt[field])) attemptIssues.push(`ATTEMPT_${field.toUpperCase()}_INVALID`);
    }
    if (typeof attempt.paymentId !== "string" || !HASH_RE.test(attempt.paymentId)) attemptIssues.push("ATTEMPT_PAYMENT_ID_INVALID");
    if (typeof attempt.amount !== "string" || !DIGITS_RE.test(attempt.amount) || BigInt(attempt.amount) <= 0n) attemptIssues.push("ATTEMPT_AMOUNT_INVALID");
    if (typeof attempt.transactionHash !== "string" || !HASH_RE.test(attempt.transactionHash)) attemptIssues.push("ATTEMPT_TRANSACTION_HASH_INVALID");
    if (parseIsoSeconds(attempt.attemptAt) === null) attemptIssues.push("ATTEMPT_ATTEMPT_AT_INVALID");
  }
  if (attemptIssues.length > 0) {
    return {
      ...base,
      issues: attemptIssues,
      purchaseId: attempt && nonEmpty(attempt.purchaseId) ? attempt.purchaseId : null,
    };
  }
  const attemptSeconds = parseIsoSeconds(attempt.attemptAt);
  const rawEvents = input.walletEvents;
  let working = {
    ...base,
    purchaseId: attempt.purchaseId,
    transactionHash: attempt.transactionHash,
    attemptAt: attempt.attemptAt,
    eventCount: Array.isArray(rawEvents) ? rawEvents.length : 0,
  };

  const policy = input.policy;
  const policyIssues = [];
  if (!isObject(policy)) policyIssues.push("POLICY_NOT_OBJECT");
  else if (!Number.isInteger(policy.minReleaseWaitSeconds) || policy.minReleaseWaitSeconds < 0) policyIssues.push("POLICY_MIN_RELEASE_WAIT_INVALID");
  if (policyIssues.length > 0) {
    return { ...working, verdict: "policy_malformed", holdCause: "policy_malformed", reason: "policy_malformed", issues: policyIssues };
  }
  const minWait = policy.minReleaseWaitSeconds;
  working = {
    ...working,
    minReleaseWaitSeconds: minWait,
    earliestReleaseCheckAt: formatIsoSeconds(attemptSeconds + minWait),
  };

  if (!Array.isArray(rawEvents)) {
    return { ...working, verdict: "event_malformed", holdCause: "event_malformed", reason: "event_malformed", issues: ["WALLET_EVENTS_NOT_ARRAY"] };
  }
  const eventIssues = [];
  const normalized = [];
  for (let i = 0; i < rawEvents.length; i += 1) {
    const ev = rawEvents[i];
    if (!isObject(ev)) {
      eventIssues.push(`EVENT_${i}_NOT_OBJECT`);
      continue;
    }
    const atSeconds = parseIsoSeconds(ev.at);
    if (atSeconds === null) eventIssues.push(`EVENT_${i}_AT_INVALID`);
    else if (atSeconds < attemptSeconds) eventIssues.push(`EVENT_${i}_BEFORE_ATTEMPT`);
    if (!EVENT_KINDS.includes(ev.kind)) eventIssues.push(`EVENT_${i}_KIND_INVALID`);
    if (hasOwn(ev, "text") && typeof ev.text !== "string") eventIssues.push(`EVENT_${i}_TEXT_INVALID`);
    if (ev.kind === "error_code" && !nonEmpty(ev.errorCode)) eventIssues.push(`EVENT_${i}_ERROR_CODE_MISSING`);
    let trigger = null;
    let triggerStatus = "none";
    if (ev.kind === "not_found") {
      if (typeof ev.transactionHash !== "string" || !HASH_RE.test(ev.transactionHash)) {
        eventIssues.push(`EVENT_${i}_TRANSACTION_HASH_INVALID`);
      }
      if (ev.trigger === undefined || ev.trigger === null || ev.trigger === "") {
        triggerStatus = "missing";
      } else if (typeof ev.trigger !== "string") {
        triggerStatus = "unrecognized";
      } else {
        trigger = ev.trigger;
        triggerStatus = CHECK_TRIGGERS.includes(ev.trigger) ? "allowed" : "unrecognized";
      }
    }
    normalized.push({
      index: i,
      kind: ev.kind,
      at: ev.at,
      atSeconds,
      errorCode: ev.kind === "error_code" ? ev.errorCode : null,
      trigger,
      triggerStatus,
      transactionHash: ev.kind === "not_found" ? ev.transactionHash : null,
    });
  }
  if (eventIssues.length > 0) {
    return { ...working, verdict: "event_malformed", holdCause: "event_malformed", reason: "event_malformed", issues: eventIssues };
  }

  let proposalKind = null;
  if (hasOwn(input, "proposedPayment") && input.proposedPayment !== undefined && input.proposedPayment !== null) {
    const pp = input.proposedPayment;
    if (!isObject(pp) || !PROPOSAL_KINDS.includes(pp.kind)) {
      return { ...working, verdict: "input_invalid", holdCause: "proposed_payment_malformed", reason: "proposed_payment_malformed", issues: ["PROPOSED_PAYMENT_INVALID"] };
    }
    proposalKind = pp.kind;
  }

  const preRecordedAt = attempt.preRecordedAt;
  if (preRecordedAt === undefined || preRecordedAt === null || preRecordedAt === "") {
    const out = {
      ...working,
      verdict: "pre_record_violation",
      reservationStatus: "held",
      holdCause: "pre_record_missing",
      reason: "pre_record_missing",
      issues: ["PRE_RECORD_MISSING"],
      amountCountedInRollingLimit: true,
    };
    if (proposalKind) out.proposedPayment = decideProposal("pre_record_violation", proposalKind);
    return out;
  }
  const preSeconds = parseIsoSeconds(preRecordedAt);
  if (preSeconds === null) {
    const out = {
      ...working,
      verdict: "pre_record_violation",
      reservationStatus: "held",
      holdCause: "pre_record_malformed",
      reason: "pre_record_malformed",
      issues: ["PRE_RECORD_AT_INVALID"],
      amountCountedInRollingLimit: true,
    };
    if (proposalKind) out.proposedPayment = decideProposal("pre_record_violation", proposalKind);
    return out;
  }
  if (preSeconds > attemptSeconds) {
    const out = {
      ...working,
      verdict: "pre_record_violation",
      reservationStatus: "held",
      holdCause: "pre_record_after_wallet_ask",
      reason: "pre_record_after_wallet_ask",
      issues: ["PRE_RECORD_AFTER_WALLET_ASK"],
      amountCountedInRollingLimit: true,
    };
    if (proposalKind) out.proposedPayment = decideProposal("pre_record_violation", proposalKind);
    return out;
  }

  normalized.sort((a, b) => a.atSeconds - b.atSeconds || a.index - b.index);
  let state = "held_sending";
  let holdCause = "awaiting_wallet_answer";
  let reason = "no_wallet_answer_recorded";
  let deciding = null;
  let waitElapsedSeconds = null;

  for (const ev of normalized) {
    if (ev.kind === "error_code") {
      state = "released_on_error_code";
      holdCause = null;
      reason = "wallet_error_code_answered";
      deciding = ev;
      waitElapsedSeconds = null;
      break;
    }
    if (ev.kind === "no_answer") {
      state = "held_sending";
      holdCause = "wallet_no_answer_unknown";
      reason = "wallet_no_answer_holds";
      deciding = ev;
      waitElapsedSeconds = null;
      continue;
    }
    if (ev.kind === "sent") {
      state = "held_sending";
      holdCause = "wallet_says_sent";
      reason = "wallet_says_sent_holds";
      deciding = ev;
      waitElapsedSeconds = null;
      continue;
    }
    if (ev.kind === "unclear") {
      state = "held_sending";
      holdCause = "wallet_answer_unclear";
      reason = "wallet_answer_unclear_holds";
      deciding = ev;
      waitElapsedSeconds = null;
      continue;
    }
    if (ev.kind === "error_text_only") {
      state = "held_sending";
      holdCause = "error_text_without_code_not_failure";
      reason = "error_text_cannot_fail_row";
      deciding = ev;
      waitElapsedSeconds = null;
      continue;
    }
    // ev.kind === "not_found"
    deciding = ev;
    if (ev.triggerStatus === "missing") {
      state = "held_sending";
      holdCause = "check_trigger_missing";
      reason = "negative_answer_without_check_trigger";
      waitElapsedSeconds = null;
      continue;
    }
    if (ev.triggerStatus === "unrecognized") {
      state = "held_sending";
      holdCause = "check_trigger_unrecognized";
      reason = "negative_answer_with_unrecognized_trigger";
      waitElapsedSeconds = null;
      continue;
    }
    if (ev.transactionHash.toLowerCase() !== attempt.transactionHash.toLowerCase()) {
      state = "held_sending";
      holdCause = "release_wrong_transaction";
      reason = "negative_answer_for_other_transaction";
      waitElapsedSeconds = null;
      continue;
    }
    const elapsed = ev.atSeconds - attemptSeconds;
    if (elapsed >= minWait) {
      state = "released_after_negative_answer_and_wait";
      holdCause = null;
      reason = "negative_answer_after_wait";
      waitElapsedSeconds = elapsed;
      break;
    }
    state = "release_pending_next_check";
    holdCause = "release_wait_not_elapsed";
    reason = "negative_answer_before_wait_elapsed";
    waitElapsedSeconds = elapsed;
  }

  const released = RELEASED_STATES.includes(state);
  const decidingOut = eventOut(deciding);
  const check = {
    triggers: [...CHECK_TRIGGERS],
    automatic: false,
    decidingTrigger: deciding && deciding.kind === "not_found" ? deciding.trigger ?? null : null,
    decidingCheckAt: deciding && deciding.kind === "not_found" ? deciding.at : null,
  };
  const out = {
    ...working,
    verdict: state,
    reservationStatus: released ? "released" : "held",
    newPaymentAllowed: released,
    holdCause,
    reason,
    issues: [],
    waitElapsedSeconds,
    decidingEvent: decidingOut,
    amountCountedInRollingLimit: !released,
    check,
  };
  if (proposalKind) out.proposedPayment = decideProposal(state, proposalKind);
  return out;
}

function countBy(values) {
  const out = {};
  for (const v of values) {
    if (typeof v === "string") out[v] = (out[v] ?? 0) + 1;
  }
  return out;
}

export function branchSummary(report) {
  const results = (report.cases ?? []).map((c) => c.result ?? {});
  const released = results.filter((r) => r.reservationStatus === "released").length;
  const held = results.filter((r) => r.reservationStatus === "held").length;
  const invalid = results.filter((r) => r.reservationStatus === "none").length;
  const deciding = results.filter((r) => r.decidingEvent && r.decidingEvent.kind === "not_found");
  return {
    rows: results.length,
    released,
    held,
    invalid,
    rowsByVerdict: countBy(results.map((r) => r.verdict)),
    rowsByHoldCause: countBy(results.map((r) => r.holdCause)),
    negativeAnswerChecks: deciding.length,
    checksWithPrintedTrigger: deciding.filter((r) => r.check && r.check.decidingTrigger !== null).length,
    automaticChecksObserved: 0,
    releaseAuthority: "buyer_wallet",
    textIgnoredRows: results.filter((r) => r.textIgnored === true).length,
  };
}

export function runPacket(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateWalletSend(vector.input);
    const ok = canonicalJson(actual) === canonicalJson(vector.expected);
    if (ok) passed += 1;
    cases.push({ caseId: vector.id ?? null, ok, result: actual });
  }
  const report = {
    spec: SPEC,
    packet: packet?.packetId ?? null,
    cases,
    passed,
    failed: cases.length - passed,
  };
  report.branchSummary = branchSummary(report);
  return report;
}

export function packetDigest(packet) {
  return sha256Hex(JSON.stringify(packet, null, 2) + "\n");
}

function main(argv) {
  const idx = argv.indexOf("--packet");
  const packetPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!packetPath) {
    process.stderr.write("usage: wallet-send-hold.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("wallet-send-hold: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  const report = runPacket(packet);
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.failed === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
