#!/usr/bin/env node
/**
 * bcn-pay-send.mjs -- CG-X402-BCN-SEND/1.
 *
 * Bytecoin bcn-pay row shape at commit a1a1020, as read from code and from
 * the two captured test-network rows in x402 issue #4253 (comments 8126570497
 * context and the bytecoinBCN-community follow-up). This is an addendum to
 * CG-X402-WALLET-SEND/1: it models the two-call wallet (create_transaction
 * builds, send_transaction broadcasts), the hash/fee/sent_at pre-record before
 * broadcast, the no-hash 600-second age-out, the inclusive 1800-second wait
 * from sent_at, and the release path that reads the wallet message.
 *
 * Printed on every result: check triggers (three, none automatic), trust
 * scope, text policy per phase, phase rule, pre-record rule, and whether the
 * amount is still counted in the rolling limit.
 *
 * What this is NOT: a wallet, signer, node, chain client, scheduler, durable
 * ledger or safety proof. Evidence is caller-supplied or replayed from the
 * published captured rows. No network, no clock, no funds. VERIFIED != SAFE.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const BCN_SPEC = "CG-X402-BCN-SEND/1";
export const BCN_PACKET_ID = "x402-bcn-pay-send-v0.1";
export const BCN_PACKET_ID_V02 = "x402-bcn-pay-send-v0.2";
export const BCN_CHECK_TRIGGERS = Object.freeze(["status_ask", "refetch", "reconcile"]);
export const BCN_DEFAULT_MIN_RELEASE_WAIT_SECONDS = 1800;
export const BCN_DEFAULT_NO_HASH_AGE_OUT_SECONDS = 600;
export const BCN_RELEASE_ERROR_CODE = -5;
export const BCN_RELEASE_TEXT_NEEDLE = "does not exist";
export const BCN_TRUST_SCOPE = Object.freeze({
  releaseAuthority: "buyer_wallet",
  chainCheck: false,
  secondNodeCheck: false,
  restoredWalletCouldFalselyDenySentTransaction: true,
  coldCheck: "mirror_record_once_txid_exists",
  consensusSpentPermanently: true,
});
export const BCN_BOUNDARY =
  "Caller-supplied or published captured row data only. No wallet, node, chain lookup, automatic check or payment. Release trusts the buyer's wallet and reads code -5 plus the wallet's 'does not exist' text; the send path ignores text. Wait is from sent_at and 1800 is inclusive. No-hash age-out is 600 seconds from approval (or creation). VERIFIED != SAFE; PASS != SAFE.";

export const BCN_EVENT_KINDS = Object.freeze([
  "build_no_answer",
  "build_error_code",
  "broadcast_no_answer",
  "broadcast_error_code",
  "status",
  "pay_same_key",
  "pay_other_key_same_invoice",
  "refetch_same_invoice",
  "mcp_fetch_path",
]);
export const BCN_PROPOSAL_KINDS = Object.freeze([
  "same_key_offer",
  "same_invoice_other_key_pay",
  "same_invoice_other_key_fetch",
  "x402_new_offer_same_resource_with_proof",
  "plain_pay_repeat_invoice_same_key",
  "plain_pay_repeat_invoice_other_key",
  "new_key_new_payment",
]);

const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const HASH_RE = /^[0-9a-fA-F]{64}$/;
const DIGITS_RE = /^\d+$/;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function parseSeconds(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const m = ISO_RE.exec(value);
    if (!m) return null;
    const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
    if (!Number.isFinite(ms)) return null;
    const frac = m[7] ? Number("0." + m[7]) : 0;
    return ms / 1000 + frac;
  }
  return null;
}

function formatIsoSeconds(seconds) {
  const whole = Math.floor(seconds);
  const frac = seconds - whole;
  const base = new Date(whole * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  return frac === 0 ? base : base.replace("Z", "." + String(frac).slice(2, 5) + "Z");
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

function baseResult() {
  return {
    spec: BCN_SPEC,
    verdict: "input_invalid",
    reservationStatus: "none",
    reservationReleased: false,
    newPaymentAllowed: false,
    sameKeyResendAllowed: false,
    rowStatus: null,
    rowId: null,
    requestKey: null,
    invoiceId: null,
    transactionHash: null,
    rowKeepsHashAfterRelease: null,
    rowKeepsKeyAfterRelease: null,
    sentAtClearedAfterRelease: null,
    sentAt: null,
    decidedAt: null,
    amountCountedInRollingLimit: false,
    holdCause: "input_malformed",
    reason: "input_malformed",
    issues: [],
    waitBase: "sent_at",
    minReleaseWaitSeconds: null,
    noHashAgeOutSeconds: null,
    noHashAgeSeconds: null,
    waitElapsedSeconds: null,
    earliestReleaseCheckAt: null,
    boundaryInclusive: true,
    phaseRule: "build_no_answer_fails; broadcast_no_answer_holds",
    preRecordRule: "hash_fee_sent_at_written_before_broadcast_request",
    textPolicy: {
      sendPathTextIgnored: true,
      releaseReadsErrorText: true,
      releaseRequiresErrorCode: BCN_RELEASE_ERROR_CODE,
      releaseRequiresTextIncludes: BCN_RELEASE_TEXT_NEEDLE,
    },
    callerView: null,
    check: {
      triggers: [...BCN_CHECK_TRIGGERS],
      automatic: false,
      checkRunOnPayAgain: false,
      decidingTrigger: null,
      decidingCheckAt: null,
    },
    trustScope: { ...BCN_TRUST_SCOPE },
    steps: [],
    proposedPayment: null,
    boundary: BCN_BOUNDARY,
  };
}

function eventOut(ev) {
  if (!ev) return null;
  return {
    kind: ev.kind,
    at: typeof ev.at === "number" ? formatIsoSeconds(ev.at) : ev.at ?? null,
    trigger: ev.trigger ?? null,
    errorCode: ev.errorCode ?? null,
    transactionHash: ev.transactionHash ?? null,
    text: typeof ev.text === "string" ? ev.text : null,
  };
}

function negativeWalletAnswer(ev) {
  const code = typeof ev.errorCode === "number" ? ev.errorCode : null;
  const text = typeof ev.text === "string" ? ev.text : "";
  if (code === null) return { valid: false, reason: "error_text_without_code_not_failure" };
  if (code !== BCN_RELEASE_ERROR_CODE) return { valid: false, reason: "release_requires_code_minus_5" };
  if (!text.toLowerCase().includes(BCN_RELEASE_TEXT_NEEDLE)) return { valid: false, reason: "release_text_does_not_match_negative_answer" };
  return { valid: true, reason: null };
}

function decideProposal(state, rowStatus, proposal) {
  const kind = proposal.kind;
  const held = rowStatus === "sending";
  if (kind === "same_key_offer") {
    return { kind, allowed: false, reason: "same_key_returns_same_row_no_send", sameRow: true };
  }
  if (kind === "same_invoice_other_key_pay") {
    return held
      ? { kind, allowed: false, reason: "other_key_same_invoice_returns_same_row_no_send", sameRow: true }
      : { kind, allowed: false, reason: "failed_or_sent_row_keeps_key_no_resend", sameRow: true };
  }
  if (kind === "same_invoice_other_key_fetch") {
    return held
      ? { kind, allowed: false, reason: "x402_fetch_returns_payment_unconfirmed_same_row", sameRow: true }
      : { kind, allowed: false, reason: "x402_fetch_returns_terminal_row", sameRow: true };
  }
  if (kind === "x402_new_offer_same_resource_with_proof") {
    return { kind, allowed: true, reason: "transaction_proof_makes_separate_purchase", sameRow: false };
  }
  if (kind === "plain_pay_repeat_invoice_same_key") {
    return { kind, allowed: false, reason: "same_key_still_wins_over_repeat_invoice", sameRow: true };
  }
  if (kind === "plain_pay_repeat_invoice_other_key") {
    if (proposal.repeatInvoice !== true) {
      return { kind, allowed: false, reason: "repeat_invoice_flag_not_set", sameRow: true };
    }
    if (proposal.ownerLimitsOk === false) {
      return { kind, allowed: false, reason: "owner_limits_still_apply", sameRow: false };
    }
    return { kind, allowed: true, reason: "caller_set_repeat_invoice_override", sameRow: false };
  }
  if (kind === "new_key_new_payment") {
    if (rowStatus === "sending") {
      return { kind, allowed: false, reason: "new_key_new_payment_blocked_while_held", sameRow: false };
    }
    return { kind, allowed: true, reason: "new_key_new_payment", sameRow: false };
  }
  return { kind, allowed: false, reason: "unknown_proposal", sameRow: false };
}

/**
 * evaluateBcnPay -- grade one bcn_pay row.
 * Input: { row, policy?, events, proposedPayment? }.
 */
export function evaluateBcnPay(input = {}) {
  const base = baseResult();
  if (!isObj(input)) return { ...base, issues: ["INPUT_NOT_OBJECT"] };
  const row = isObj(input.row) ? input.row : null;
  const issues = [];
  if (!row) issues.push("ROW_NOT_OBJECT");
  else {
    for (const field of ["id", "requestKey", "invoiceId", "resource"]) {
      if (typeof row[field] !== "string" || row[field].length === 0) issues.push(`ROW_${field.toUpperCase()}_INVALID`);
    }
    if (typeof row.amount !== "string" || !DIGITS_RE.test(row.amount) || BigInt(row.amount) <= 0n) issues.push("ROW_AMOUNT_INVALID");
    if (parseSeconds(row.createdAt) === null) issues.push("ROW_CREATED_AT_INVALID");
    if (row.transactionHash !== undefined && row.transactionHash !== null
      && (typeof row.transactionHash !== "string" || !HASH_RE.test(row.transactionHash))) issues.push("ROW_TRANSACTION_HASH_INVALID");
    if (row.sentAt !== undefined && row.sentAt !== null && parseSeconds(row.sentAt) === null) issues.push("ROW_SENT_AT_INVALID");
    if (row.preRecordedAt !== undefined && row.preRecordedAt !== null && parseSeconds(row.preRecordedAt) === null) issues.push("ROW_PRE_RECORDED_AT_INVALID");
    if (["sending", "failed", "sent"].includes(row.status) === false && row.status !== undefined) issues.push("ROW_STATUS_INVALID");
  }
  if (issues.length > 0) {
    return { ...base, issues, rowId: row?.id ?? null };
  }

  const policy = isObj(input.policy) ? input.policy : {};
  const minWait = policy.minReleaseWaitSeconds === undefined ? BCN_DEFAULT_MIN_RELEASE_WAIT_SECONDS : policy.minReleaseWaitSeconds;
  const ageOut = policy.noHashAgeOutSeconds === undefined ? BCN_DEFAULT_NO_HASH_AGE_OUT_SECONDS : policy.noHashAgeOutSeconds;
  if (!Number.isInteger(minWait) || minWait < 0) return { ...base, issues: ["POLICY_MIN_RELEASE_WAIT_INVALID"] };
  if (!Number.isInteger(ageOut) || ageOut < 0) return { ...base, issues: ["POLICY_NO_HASH_AGE_OUT_INVALID"] };

  if (!Array.isArray(input.events) || input.events.length === 0) {
    return { ...base, issues: ["EVENTS_NOT_ARRAY_OR_EMPTY"] };
  }
  const normalized = [];
  for (let i = 0; i < input.events.length; i += 1) {
    const ev = input.events[i];
    if (!isObj(ev) || !BCN_EVENT_KINDS.includes(ev.kind)) {
      return { ...base, issues: [`EVENT_${i}_INVALID`] };
    }
    const at = parseSeconds(ev.at);
    if (at === null) return { ...base, issues: [`EVENT_${i}_AT_INVALID`] };
    normalized.push({ ...ev, index: i, atSeconds: at });
  }
  normalized.sort((a, b) => a.atSeconds - b.atSeconds || a.index - b.index);

  if (hasOwn(input, "proposedPayment") && input.proposedPayment !== null && input.proposedPayment !== undefined) {
    if (!isObj(input.proposedPayment) || !BCN_PROPOSAL_KINDS.includes(input.proposedPayment.kind)) {
      return { ...base, issues: ["PROPOSED_PAYMENT_INVALID"] };
    }
  }

  const createdAt = parseSeconds(row.createdAt);
  const approvalAt = row.approvalAt !== undefined && row.approvalAt !== null ? parseSeconds(row.approvalAt) : null;
  const sentAt = row.sentAt !== undefined && row.sentAt !== null ? parseSeconds(row.sentAt) : null;
  const preRecordedAt = row.preRecordedAt !== undefined && row.preRecordedAt !== null
    ? parseSeconds(row.preRecordedAt)
    : (sentAt !== null ? sentAt : null);
  const transactionHash = typeof row.transactionHash === "string" ? row.transactionHash.toLowerCase() : null;
  const hasHash = transactionHash !== null;
  let rowStatus = row.status ?? "sending";

  const out = {
    ...base,
    rowStatus,
    rowId: row.id,
    requestKey: row.requestKey,
    invoiceId: row.invoiceId,
    transactionHash: row.transactionHash ?? null,
    sentAt: sentAt === null ? null : formatIsoSeconds(sentAt),
    amountCountedInRollingLimit: rowStatus === "sending" || rowStatus === "sent",
    minReleaseWaitSeconds: minWait,
    noHashAgeOutSeconds: ageOut,
    earliestReleaseCheckAt: hasHash && sentAt !== null ? formatIsoSeconds(sentAt + minWait) : null,
    issues: [],
  };

  const steps = [];
  const firstEventAt = normalized[0].atSeconds;
  if (createdAt > firstEventAt) {
    return { ...out, verdict: "pre_record_violation", reservationStatus: "held", holdCause: "row_written_after_wallet_ask", reason: "row_written_after_wallet_ask", amountCountedInRollingLimit: true };
  }
  if (hasHash) {
    if (preRecordedAt === null) {
      return { ...out, verdict: "pre_record_violation", reservationStatus: "held", holdCause: "pre_record_missing", reason: "pre_record_missing", amountCountedInRollingLimit: true };
    }
    if (sentAt === null) {
      return { ...out, verdict: "pre_record_violation", reservationStatus: "held", holdCause: "sent_at_missing", reason: "sent_at_missing", amountCountedInRollingLimit: true };
    }
    if (preRecordedAt > sentAt) {
      return { ...out, verdict: "pre_record_violation", reservationStatus: "held", holdCause: "pre_record_after_broadcast_request", reason: "pre_record_after_broadcast_request", amountCountedInRollingLimit: true };
    }
  }

  let terminal = null;
  let callerView = null;
  let deciding = null;
  let decidingTrigger = null;
  let decidingCheckAt = null;

  for (const ev of normalized) {
    if (terminal !== null) {
      if (ev.kind === "pay_same_key") {
        callerView = rowStatus === "failed" ? "same_failed_row_returned_no_send" : "same_row_returned_no_send";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, skipped: true, reason: "row_terminal_same_row_returned_no_send", rowStatus, callerView });
      } else if (ev.kind === "pay_other_key_same_invoice") {
        callerView = "same_row_returned_with_note_no_send";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, skipped: true, reason: "row_terminal_same_row_returned_no_send", rowStatus, callerView });
      } else if (ev.kind === "refetch_same_invoice") {
        callerView = rowStatus === "failed" ? "failed" : rowStatus === "sent" ? "sent" : "payment_unconfirmed";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, skipped: true, reason: "row_terminal_existing_row_returned", rowStatus, callerView });
      } else if (ev.kind === "mcp_fetch_path") {
        callerView = rowStatus === "failed" ? "failed" : rowStatus === "sent" ? "sent" : "payment_unconfirmed";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, skipped: true, reason: "row_terminal_mcp_fetch_path_existing_row_returned", rowStatus, callerView });
      } else {
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, skipped: true, reason: "row_terminal", rowStatus, callerView });
      }
      continue;
    }
    if (ev.kind === "build_no_answer") {
      if (hasHash) {
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: "input_invalid", reason: "build_no_answer_with_hash" });
        return { ...out, verdict: "input_invalid", issues: ["BUILD_NO_ANSWER_WITH_HASH"], steps };
      }
      terminal = {
        verdict: "failed_build_no_answer",
        holdCause: "build_interrupted_before_hash",
        reason: "no_hash_and_build_call_unanswered_nothing_broadcast",
      };
      rowStatus = "failed";
      deciding = ev;
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: terminal.verdict, reason: terminal.reason });
      continue;
    }
    if (ev.kind === "build_error_code" || ev.kind === "broadcast_error_code") {
      if (typeof ev.errorCode !== "number") {
        return { ...out, verdict: "input_invalid", issues: ["ERROR_CODE_MISSING"], steps };
      }
      if (ev.kind === "broadcast_error_code" && !hasHash) {
        terminal = {
          verdict: "failed_build_no_answer",
          holdCause: "no_hash_before_broadcast",
          reason: "no_answer_or_no_code_without_hash_fails_at_once",
        };
      } else {
        terminal = {
          verdict: "failed_wallet_error_code",
          holdCause: null,
          reason: "structured_wallet_error_code_answered_send_path_text_ignored",
        };
      }
      rowStatus = "failed";
      deciding = ev;
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: terminal.verdict, reason: terminal.reason, errorCode: ev.errorCode });
      continue;
    }
    if (ev.kind === "broadcast_no_answer") {
      if (!hasHash) {
        terminal = {
          verdict: "failed_build_no_answer",
          holdCause: "no_hash_before_broadcast",
          reason: "no_answer_while_no_hash_fails_at_once_nothing_could_have_been_broadcast",
        };
        rowStatus = "failed";
        deciding = ev;
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: terminal.verdict, reason: terminal.reason });
        continue;
      }
      if (ev.atSeconds < preRecordedAt) {
        return { ...out, verdict: "pre_record_violation", reservationStatus: "held", holdCause: "broadcast_before_pre_record", reason: "hash_fee_sent_at_must_be_written_before_broadcast", amountCountedInRollingLimit: true, steps };
      }
      terminal = null;
      deciding = ev;
      decidingTrigger = null;
      callerView = null;
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: "held_sending", reason: "broadcast_no_answer_with_hash_holds", transactionHash, sentAt: formatIsoSeconds(sentAt) });
      continue;
    }
    if (ev.kind === "status") {
      const trigger = typeof ev.trigger === "string" ? ev.trigger : null;
      if (trigger === null || !BCN_CHECK_TRIGGERS.includes(trigger)) {
        const trigOut = trigger ?? null;
        deciding = ev;
        decidingTrigger = trigOut;
        decidingCheckAt = ev.atSeconds;
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger: trigOut, verdict: "held_sending", reason: "trigger_not_qualifying_never_releases" });
        continue;
      }
      if (!hasHash) {
        const age = ev.atSeconds - (approvalAt ?? createdAt);
        out.noHashAgeSeconds = Math.floor(age);
        deciding = ev;
        decidingTrigger = trigger;
        decidingCheckAt = ev.atSeconds;
        if (age >= ageOut) {
          terminal = {
            verdict: "failed_interrupted_before_build",
            holdCause: "no_hash_age_out",
            reason: "sending_row_without_hash_older_than_age_out_failed_without_wallet_call",
          };
          rowStatus = "failed";
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, ageSeconds: Math.floor(age), verdict: terminal.verdict, reason: terminal.reason });
        } else {
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, ageSeconds: Math.floor(age), verdict: "held_sending", reason: "young_no_hash_row_skipped_another_process_may_be_building" });
        }
        continue;
      }
      deciding = ev;
      decidingTrigger = trigger;
      decidingCheckAt = ev.atSeconds;
      if (ev.result === "sent") {
        rowStatus = "sent";
        callerView = "sent";
        terminal = { verdict: "reconciled_sent", holdCause: null, reason: "wallet_status_ask_found_transaction_sent" };
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, verdict: terminal.verdict, reason: terminal.reason });
        continue;
      }
      if (ev.result === "sending" || ev.result === undefined) {
        callerView = "sending";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, verdict: "held_sending", reason: "wallet_reports_sending_or_unclear" });
        continue;
      }
      if (ev.result === "not_found") {
        if (typeof ev.transactionHash === "string" && ev.transactionHash.toLowerCase() !== transactionHash) {
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, verdict: "held_sending", reason: "negative_answer_for_other_transaction", transactionHash: ev.transactionHash });
          continue;
        }
        const negative = negativeWalletAnswer(ev);
        if (!negative.valid) {
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, verdict: "held_sending", reason: negative.reason, errorCode: ev.errorCode ?? null, text: ev.text ?? null });
          continue;
        }
        const elapsed = ev.atSeconds - sentAt;
        out.waitElapsedSeconds = Math.floor(elapsed);
        if (elapsed >= minWait) {
          rowStatus = "failed";
          callerView = "failed";
          terminal = {
            verdict: "released_after_negative_answer_and_wait",
            holdCause: null,
            reason: "code_minus_5_and_does_not_exist_text_after_wait_from_sent_at",
          };
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, waitElapsedSeconds: Math.floor(elapsed), verdict: terminal.verdict, reason: terminal.reason, errorCode: ev.errorCode, text: ev.text });
        } else {
          callerView = "sending";
          steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, trigger, waitElapsedSeconds: Math.floor(elapsed), verdict: "release_pending_next_check", reason: "negative_answer_before_wait_elapsed_holds", errorCode: ev.errorCode, text: ev.text });
          out.verdict = "release_pending_next_check";
        }
        continue;
      }
      return { ...out, verdict: "input_invalid", issues: ["STATUS_RESULT_INVALID"], steps };
    }
    if (ev.kind === "pay_same_key") {
      callerView = "same_row_returned_no_send";
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: rowStatus === "sending" ? "held_sending" : rowStatus, callerView, reason: "pay_again_same_key_returns_row_no_check" });
      continue;
    }
    if (ev.kind === "pay_other_key_same_invoice") {
      callerView = "same_row_returned_with_note_no_send";
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: rowStatus === "sending" ? "held_sending" : rowStatus, callerView, reason: "other_key_same_invoice_returns_same_row_no_send" });
      continue;
    }
    if (ev.kind === "refetch_same_invoice") {
      callerView = rowStatus === "sending" ? "payment_unconfirmed" : rowStatus;
      steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: rowStatus === "sending" ? "held_sending" : rowStatus, callerView, reason: "refetch_returns_existing_row_no_second_send" });
      continue;
    }
    if (ev.kind === "mcp_fetch_path") {
      deciding = ev;
      decidingTrigger = "refetch";
      decidingCheckAt = ev.atSeconds;
      if (rowStatus === "sending") {
        callerView = "payment_unconfirmed";
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: "held_sending", callerView, reason: "mcp_fetch_path_returns_payment_unconfirmed_no_send" });
      } else {
        callerView = rowStatus;
        steps.push({ at: formatIsoSeconds(ev.atSeconds), kind: ev.kind, verdict: rowStatus, callerView, reason: "mcp_fetch_path_returns_existing_row_no_send" });
      }
      continue;
    }
  }

  let verdict;
  let reservationStatus;
  let reservationReleased = false;
  if (terminal !== null) {
    verdict = terminal.verdict;
    if (verdict === "reconciled_sent") {
      reservationStatus = "sent";
    } else if (verdict === "released_after_negative_answer_and_wait") {
      reservationStatus = "released";
      reservationReleased = true;
    } else {
      reservationStatus = "failed";
      reservationReleased = true;
    }
  } else if (deciding && deciding.kind === "status" && !hasHash) {
    verdict = "held_sending";
    reservationStatus = "held";
  } else {
    verdict = out.verdict === "release_pending_next_check" ? "release_pending_next_check" : "held_sending";
    reservationStatus = "held";
  }

  const released = reservationReleased && verdict !== "reconciled_sent";
  const sentAtAfterRelease = released ? null : (sentAt === null ? null : formatIsoSeconds(sentAt));
  const result = {
    ...out,
    verdict,
    reservationStatus,
    reservationReleased,
    newPaymentAllowed: verdict === "released_after_negative_answer_and_wait" || verdict === "failed_build_no_answer" || verdict === "failed_wallet_error_code" || verdict === "failed_interrupted_before_build",
    sameKeyResendAllowed: false,
    rowStatus,
    sentAt: sentAtAfterRelease,
    decidedAt: deciding ? formatIsoSeconds(deciding.atSeconds) : null,
    holdCause: terminal ? terminal.holdCause : (verdict === "release_pending_next_check" ? "release_wait_not_elapsed" : "awaiting_wallet_answer_or_terminal"),
    reason: terminal ? terminal.reason : (verdict === "release_pending_next_check" ? "negative_answer_before_wait_elapsed" : "held_without_terminal_answer"),
    amountCountedInRollingLimit: verdict === "held_sending" || verdict === "release_pending_next_check" || verdict === "reconciled_sent",
    rowKeepsHashAfterRelease: released ? hasHash : null,
    rowKeepsKeyAfterRelease: released ? true : null,
    sentAtClearedAfterRelease: released ? true : null,
    callerView,
    steps,
    check: {
      triggers: [...BCN_CHECK_TRIGGERS],
      automatic: false,
      checkRunOnPayAgain: false,
      decidingTrigger,
      decidingCheckAt: decidingCheckAt === null ? null : formatIsoSeconds(decidingCheckAt),
    },
    decidingEvent: eventOut(deciding && deciding.kind === "status" ? deciding : null),
  };
  if (input.proposedPayment && isObj(input.proposedPayment)) {
    result.proposedPayment = decideProposal(verdict, rowStatus, input.proposedPayment);
  }
  return result;
}

export function replayCapturedBcnRows(captured) {
  const rows = Array.isArray(captured?.captured_rows) ? captured.captured_rows : [];
  return {
    spec: BCN_SPEC,
    source: captured?.source ?? null,
    limits: Array.isArray(captured?.limits) ? captured.limits : [],
    withheld: Array.isArray(captured?.withheld) ? captured.withheld : [],
    rows: rows.map((r) => ({
      capture_id: r.capture_id,
      outcome: r.outcome,
      result: evaluateBcnPay(r.input),
    })),
  };
}

export function runBcnPacket(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateBcnPay(vector.input);
    const ok = canonicalJson(actual) === canonicalJson(vector.expected);
    if (ok) passed += 1;
    cases.push({ caseId: vector.id ?? null, ok, result: actual });
  }
  return { spec: BCN_SPEC, packet: packet?.packetId ?? null, cases, passed, failed: cases.length - passed };
}

export function packetDigest(packet) {
  return sha256Hex(JSON.stringify(packet, null, 2) + "\n");
}

function main(argv) {
  const idx = argv.indexOf("--packet");
  const capturedIdx = argv.indexOf("--captured");
  if (capturedIdx >= 0) {
    const p = argv[capturedIdx + 1];
    if (!p) { process.stderr.write("usage: --captured <path>\n"); process.exitCode = 2; return; }
    const data = JSON.parse(readFileSync(p, "utf8"));
    process.stdout.write(JSON.stringify(replayCapturedBcnRows(data), null, 2) + "\n");
    return;
  }
  const packetPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!packetPath) { process.stderr.write("usage: --packet <path> | --captured <path>\n"); process.exitCode = 2; return; }
  const packet = JSON.parse(readFileSync(packetPath, "utf8"));
  const report = runBcnPacket(packet);
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.failed === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
