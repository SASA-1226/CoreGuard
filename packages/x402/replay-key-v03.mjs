#!/usr/bin/env node
/**
 * replay-key-v03.mjs -- CG-X402-REPLAY-KEY/3, packet cut v0.3.
 *
 * Additive correction after bytecoinBCN-community's comment on x402 issue
 * #4198 (comment 8160821419), read from published bcnpay.py at 1892901.
 *
 * What v0.3 corrects against the frozen v0.2 packet:
 *
 * 1. Pending mapping. A pending row stores the caller key; only refused rows
 *    are stored without it. Same key while pending returns the same row with
 *    no new send, row or audit event. Another key with the same address and
 *    non-empty Payment ID returns that row through the invoice rule, which
 *    covers pending, sending and sent. Another key without a Payment ID, or
 *    with repeat_invoice, follows ordinary rules and may create another
 *    pending row; a fresh key is blocked only by the same invoice. The owner
 *    caps waiting rows. After rejection or expiry the key stays bound; a
 *    fresh key for the same invoice is no longer blocked because the invoice
 *    rule looks only at pending, sending and sent. Pending expires lazily at
 *    the next status, list, approve or fetch call after the approval window
 *    (or earlier when an x402 offer lapses); until that call it is still
 *    pending for the invoice rule. Only the owner approves or rejects, from
 *    the CLI, never through MCP.
 *
 * 2. Audit hash chain. Implements the published check: drop h, serialize the
 *    parsed record with Python json.dumps(sort_keys=True, separators=(",",":"),
 *    ensure_ascii=False), sha256 the UTF-8 bytes. prev is the previous h, 64
 *    zeros for the first line. A non-JSON line or a line without h contributes
 *    sha256(raw line without trailing newline) as the next prev. An optional
 *    notary anchor only covers history up to the last anchor. Because no real
 *    log lines or anchors are published, auditHashChainVerified and
 *    realHeldSequence stay false for bcn-pay rows in this packet; the local
 *    synthetic chain result is printed separately.
 *
 * Seller fingerprint rows wrap the frozen v0.2 grader; its bytes and report
 * remain untouched. Offline only: no SQLite database, wallet, HTTP server,
 * replay cache, node, chain or notary call, payment or debit.
 * VERIFIED != SAFE; PASS != SAFE.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  IDENTITY_MODES,
  VERIFICATIONS,
  SELLER_SCOPE,
  canonicalJson,
  evaluateReplayKeyV02,
} from "./replay-key-v02.mjs";

export { IDENTITY_MODES, VERIFICATIONS, SELLER_SCOPE };
export const SPEC = "CG-X402-REPLAY-KEY/3";
export const PACKET_ID = "x402-replay-key-v0.3";
export const RETRY_KEYS = Object.freeze(["same", "fresh"]);
export const AUDIT_PATH_EVENTS = Object.freeze([
  "refused",
  "pending",
  "sent",
  "failed",
  "reconciled",
]);
export const AUDIT_LIFECYCLE_EVENTS = Object.freeze(["approved", "rejected", "expired"]);
export const AUDIT_ALL_EVENTS = Object.freeze([...AUDIT_PATH_EVENTS, ...AUDIT_LIFECYCLE_EVENTS]);
export const EXPIRY_TRIGGERS = Object.freeze(["status", "list", "approve", "fetch"]);
export const PROBE_KINDS = Object.freeze(["pay", "approve", "reject", "status", "list", "fetch"]);
export const PROBE_ACTORS = Object.freeze(["agent_mcp", "owner_cli"]);
export const ZERO64 = "0".repeat(64);
export const AUDIT_SCOPE = Object.freeze({
  source: "published_bcnpay_code_1892901_and_issue_4198_bytecoin_correction_8160821419",
  eventsOnPath: "refused,pending,sent,failed,reconciled",
  pendingLifecycleEvents: "approved,rejected,expired",
  refusedRowStoredWithoutCallerKey: true,
  pendingRowStoredWithCallerKey: true,
  sameKeyReturnsSameRowNoNewSendRowAudit: true,
  invoiceRuleStatuses: "pending,sending,sent",
  invoiceRuleNeedsNonEmptyPaymentId: true,
  invoiceRuleSkippedOnRepeatInvoice: true,
  freshKeyBlockedOnlyBySameInvoice: true,
  maxPendingCapsWaitingRows: true,
  pendingExpiryLazyOn: "status,list,approve,fetch",
  rejectedOrExpiredKeyStaysBound: true,
  freshKeySameInvoiceUnblockedAfterRejectOrExpire: true,
  ownerDecisionsCliOnlyNotMcp: true,
  amountsAreStrings: true,
  noopCheckWritesNoEvent: true,
  pollCountRecoverableFromLog: false,
  hashChainFormula:
    "sha256(utf8(json.dumps(record_without_h, sort_keys=True, separators=(',',':'), ensure_ascii=False)))",
  hashChainFieldsPresent: true,
  hashChainVerified: false,
  realHeldSequenceAvailable: false,
  notaryAnchorCoverage: "history_up_to_last_anchor_only",
  postAuthorizationRefusalInBcnPay: false,
  payerInBcnRecords: false,
});
export const BOUNDARY =
  "Offline grader over caller-supplied seller requests/prior rows and caller-supplied audit-log lines. No SQLite database, wallet, HTTP server, replay cache, node, chain or notary call, payment or debit. The terms-and-route preimage is printed so it can be compared byte for byte. Payer must be the verified payer; an asserted header is ignored. The bcn-pay audit path is read from published bcnpay.py at 1892901 and the correction in comment 8160821419: pending rows store the caller key, only refused rows do not, the invoice rule covers pending/sending/sent, and pending expires lazily on the documented calls. The audit hash formula is checked over synthetic caller-supplied lines; no real log lines or anchors were published, so auditHashChainVerified and realHeldSequence remain false. VERIFIED != SAFE; PASS != SAFE.";
const SELLER_RULES = Object.freeze([
  "The exact #4930 e858720 terms-and-route preimage is JSON.stringify([scheme, network, asset.toLowerCase(), amount, payTo.toLowerCase(), method.toUpperCase(), path]); the preimage and its sha256 are printed on every seller row.",
  "The terms-and-route fingerprint is hashed over the exact preimage bytes; Python uses json.dumps(..., separators=(\",\", \":\")) so both legs produce the same bytes.",
  "Amount keeps its JSON type in the preimage: \"10000\" and 10000 are different strings and are not coerced.",
  "EVM 0x40 payer addresses are lower-cased; any other payer encoding is compared exactly, never lower-cased.",
  "Payer in terms_route_payer modes must be the verified payer from the payment payload; an asserted header is ignored and fails closed.",
  "The seller cache key is id + \"|\" + method + \" \" + path; a different method or path is 409 request binding mismatch before identity is checked.",
  "signed_bytes mode reproduces v0.1 fingerprint sha256(signatureBytes) + \":\" + sha256(body): it refuses a legitimate re-sign and replays changed terms when signature bytes and body stay the same.",
  "terms_route mode replays across a re-sign, across a second wallet and across different bodies: all are named rows, not hidden.",
  "terms_route_payer mode replays a legitimate re-sign and refuses a second wallet, but still replays a different body unless the body digest is included.",
  "terms_route_payer_body binds terms, route, payer and sha256(body) while leaving signed bytes out.",
]);
const SELLER_PRECEDENCE = Object.freeze([
  "input_invalid beats every row when mode, request, prior, policy or payer verification is malformed",
  "expired prior rows are not served; a verified request stores a new row",
  "different method or path on same id is 409 request_binding_mismatch and identityChecked false",
  "same id and route with a different selected identity is 409 identity_mismatch and serves no stored body",
  "same id, route and selected identity inside TTL replays the stored response with debitedUnits 0",
]);
export const RULES = Object.freeze([
  ...SELLER_RULES,
  "A bcn-pay pending row stores the caller key; only refused rows are stored without it; every other payment row stores it.",
  "Same key while pending returns the same row (same id, status pending), sends nothing, writes no new row and writes no new audit event.",
  "Another key with the same address and a non-empty Payment ID returns the same row through the invoice rule, which covers pending, sending and sent.",
  "Another key without a Payment ID, or with repeat_invoice set, follows ordinary rules and may create another pending row; a fresh key is blocked only by the same invoice.",
  "The owner's max_pending cap counts waiting rows; a new payment above the cap is refused (refused row stored without caller key) while the existing pending row is unchanged.",
  "After owner rejection or lazy expiry the key stays bound to the old row and returns it with no send; a fresh key for the same invoice is no longer blocked because the invoice rule looks only at pending, sending and sent.",
  "Pending is marked expired at the next status, list, approve or fetch call after the approval window, or earlier for an x402 purchase if the seller's offer runs out first; until such a call it is still pending for the invoice rule.",
  "Only the owner approves or rejects, from the CLI; MCP cannot approve or reject.",
  "Audit h is sha256 over UTF-8 of Python json.dumps(record without h, sort_keys=True, separators=(',',':'), ensure_ascii=False); stored spacing and key order are not hashed, and amounts are strings.",
  "Audit prev is the previous h, 64 zeros for the first line; a non-JSON line or a line without h contributes sha256 of its raw text without trailing newline as the next prev.",
  "The chain check requires each line's prev to equal the previous h and the recomputed h to equal the stored one; a chain alone does not prove completeness or that a whole file was not rewritten.",
  "An optional notary anchor fixes history up to the last anchored head only; later lines and unanchored files are not covered, and no real log or anchor is published here.",
]);
export const PRECEDENCE = Object.freeze([
  ...SELLER_PRECEDENCE,
  "in bcn audit logs, malformed documented events fail closed before any state transition or probe",
  "the stored request key is checked before the invoice rule: same key returns its own row even after rejection or expiry",
  "the invoice rule is checked only when no key row matched, a non-empty Payment ID is present, repeat_invoice is false, and row status is pending, sending or sent",
  "pending expiry runs before status, list, approve and fetch actions, never before pay or reject",
  "owner CLI check runs before approve/reject; an MCP actor can never approve or reject",
  "a lack of published real log lines or anchors keeps auditHashChainVerified and realHeldSequence false even when synthetic lines are intact",
]);

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}

function isNonNegInt(v) {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function sha256Hex(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

function pythonStyleJson(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number in audit record");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(pythonStyleJson).join(",") + "]";
  if (isObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + pythonStyleJson(value[k])).join(",") + "}";
  }
  return "null";
}

export function auditHash(record) {
  const body = {};
  for (const key of Object.keys(record)) {
    if (key !== "h") body[key] = record[key];
  }
  return sha256Hex(pythonStyleJson(body));
}

function baseDefaults() {
  return {
    spec: SPEC,
    side: null,
    verdict: "input_invalid",
    reason: "input_malformed",
    issues: [],
    boundary: BOUNDARY,
    keyScope: { namespace: "one_owner_one_agent_local_db", requestKeySentToSeller: false },
    sellerScope: { ...SELLER_SCOPE },
    auditScope: { ...AUDIT_SCOPE },
    requestKey: null,
    keyState: null,
    keyReusable: false,
    refusalClass: "none",
    authorizationExists: null,
    paymentsCreated: 0,
    amountCountedInRollingLimit: false,
    reconcileRequired: false,
    transactionHash: null,
    eventCount: 0,
    ignoredEvents: 0,
    retryOutcome: null,
    newPaymentRule: "none",
    newPaymentAllowed: false,
    freshKeyMayStartNewPayment: false,
    noopChecksProvided: 0,
    noopChecksVisibleInLog: 0,
    pollCountRecoverableFromLog: false,
    auditHashChainFieldsPresent: false,
    auditHashChainVerified: false,
    realHeldSequence: false,
    cacheMode: null,
    identityMode: null,
    httpStatus: null,
    conflict: false,
    replay: false,
    storedResponseServed: null,
    requestBindingChecked: false,
    identityChecked: false,
    fingerprintChecked: false,
    identityMatches: null,
    routeMatches: null,
    termsRoutePreimage: null,
    termsRouteFingerprint: null,
    termsRoutePayerPreimage: null,
    termsRoutePayerFingerprint: null,
    signedBytesFingerprint: null,
    bodySha256: null,
    payerSource: null,
    payerNormalized: null,
    sameTermsRoute: null,
    samePayer: null,
    sameBody: null,
    sameSignatureBytes: null,
    reSignSamePayer: false,
    secondWalletSameTerms: false,
    differentBodySameTermsPayer: false,
    legitimateRetryRefused: false,
    secondWalletServedFirstBody: false,
    storedBodyServedForDifferentBody: false,
    differentTermsReplayed: false,
    replayWindowSeconds: null,
    remainingTtlSeconds: null,
    replayExpired: false,
    verificationRequired: false,
    unknownTxCheckPerformed: null,
    rowWritten: false,
    debitedUnits: 0,
    textIgnored: true,
    callerKeyStored: null,
    keyBound: null,
    pendingVisibleToInvoiceRule: null,
    pendingVisibleUntilNextTrigger: null,
    lazyExpiryTriggered: false,
    lazyExpiryTrigger: null,
    pendingExpiryReason: null,
    lazyExpiryEventAdded: false,
    invoiceRuleMatched: null,
    invoiceRuleStatuses: "pending,sending,sent",
    sameInvoice: null,
    repeatInvoice: null,
    waitingRows: null,
    maxPending: null,
    newPaymentWouldWait: null,
    retryRowId: null,
    retryReturnedStatus: null,
    retrySendsNewPayment: null,
    retryWritesNewRow: null,
    retryWritesNewAuditEvent: null,
    retryRefusedReason: null,
    freshKeyBlockedBySameInvoice: null,
    retryStoresRefusedRowWithoutKey: null,
    retryCreatesPendingRow: null,
    probeKind: null,
    decisionActor: null,
    decisionAllowed: null,
    decisionAuditEvent: null,
    ownerCliOnly: true,
    mcpCanApproveOrReject: false,
    chainRecords: 0,
    chainHead: null,
    chainIntact: null,
    chainProblems: [],
    syntheticChainIntact: false,
    notaryAnchored: false,
    lastAnchor: null,
    anchorMatchesLineHead: null,
    anchorCoversThroughLine: null,
    uncoveredAfterAnchor: null,
    wholeFileCompletenessProvedByChainAlone: false,
  };
}

function withV03Base(out) {
  return {
    ...baseDefaults(),
    ...out,
    spec: SPEC,
    boundary: BOUNDARY,
    auditScope: { ...AUDIT_SCOPE },
    sellerScope: { ...SELLER_SCOPE },
  };
}

function statusLabel(keyState) {
  if (keyState === "pending_owner") return "pending";
  if (keyState === "sending") return "sending";
  if (keyState === "sent_unsettled") return "sent";
  if (keyState === "settled") return "sent";
  if (keyState === "failed_bound") return "failed";
  if (keyState === "released_failed") return "failed";
  if (keyState === "rejected_bound") return "rejected";
  if (keyState === "expired_bound") return "expired";
  return null;
}

function auditMalformed(input, issues, eventCount) {
  return withV03Base({
    side: "bcn_audit",
    verdict: "audit_event_malformed",
    reason: "documented_audit_event_malformed",
    issues,
    requestKey: nonEmpty(input.requestKey) ? input.requestKey : null,
    keyState: "none",
    keyReusable: false,
    retryOutcome: null,
    newPaymentRule: "none",
    eventCount,
    ignoredEvents: 0,
    auditHashChainFieldsPresent: false,
    auditHashChainVerified: false,
    syntheticChainIntact: false,
    textIgnored: true,
  });
}

function verifyEventObjects(events) {
  let prev = ZERO64;
  let records = 0;
  const problems = [];
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!isObject(ev)) {
      const problem = `line ${i + 1}: not JSON`;
      problems.push(problem);
      prev = sha256Hex(pythonStyleJson(ev));
      records += 1;
      continue;
    }
    records += 1;
    if (!hasOwn(ev, "h")) {
      prev = sha256Hex(pythonStyleJson(ev));
      continue;
    }
    if (ev.prev !== prev) {
      problems.push(`line ${i + 1}: 'prev' does not match the line before (deleted or moved lines)`);
    }
    let recomputed = null;
    try {
      recomputed = auditHash(ev);
    } catch {
      recomputed = null;
    }
    if (recomputed !== ev.h) {
      problems.push(`line ${i + 1}: content does not match its hash (edited)`);
    }
    prev = typeof ev.h === "string" ? ev.h : prev;
  }
  return {
    records,
    head: prev,
    intact: problems.length === 0,
    problems: problems.slice(0, 20),
  };
}

function evaluateBcnAudit(input) {
  const issues = [];
  if (!nonEmpty(input.requestKey)) issues.push("REQUEST_KEY_INVALID");
  if (!Array.isArray(input.events)) issues.push("EVENTS_NOT_ARRAY");
  let noopChecks = 0;
  if (hasOwn(input, "noopChecks") && input.noopChecks !== undefined && input.noopChecks !== null) {
    if (!isNonNegInt(input.noopChecks)) issues.push("NOOP_CHECKS_INVALID");
    else noopChecks = input.noopChecks;
  }
  const probe = isObject(input.probe) ? input.probe : null;
  if (hasOwn(input, "probe") && input.probe !== undefined && input.probe !== null && !isObject(input.probe)) {
    issues.push("PROBE_NOT_OBJECT");
  }
  const pendingProbe = isObject(input.pendingProbe) ? input.pendingProbe : null;
  if (
    hasOwn(input, "pendingProbe") &&
    input.pendingProbe !== undefined &&
    input.pendingProbe !== null &&
    !isObject(input.pendingProbe)
  ) {
    issues.push("PENDING_PROBE_NOT_OBJECT");
  }
  const pr = probe ?? {};
  const pp = pendingProbe ?? {};
  if (probe) {
    if (!PROBE_KINDS.includes(pr.kind)) issues.push("PROBE_KIND_INVALID");
    if (pr.kind === "pay" && !RETRY_KEYS.includes(pr.requestKey)) issues.push("PROBE_REQUEST_KEY_INVALID");
    if (hasOwn(pr, "actor") && !PROBE_ACTORS.includes(pr.actor)) issues.push("PROBE_ACTOR_INVALID");
    if (hasOwn(pr, "address") && !["same", "different"].includes(pr.address)) issues.push("PROBE_ADDRESS_INVALID");
    if (hasOwn(pr, "paymentId") && !["nonempty", "absent"].includes(pr.paymentId)) {
      issues.push("PROBE_PAYMENT_ID_INVALID");
    }
    if (hasOwn(pr, "repeatInvoice") && typeof pr.repeatInvoice !== "boolean") {
      issues.push("PROBE_REPEAT_INVOICE_INVALID");
    }
    if (hasOwn(pr, "waitingRows") && !isNonNegInt(pr.waitingRows)) issues.push("PROBE_WAITING_ROWS_INVALID");
    if (hasOwn(pr, "maxPending") && !isNonNegInt(pr.maxPending)) issues.push("PROBE_MAX_PENDING_INVALID");
    if (hasOwn(pr, "wouldWait") && typeof pr.wouldWait !== "boolean") issues.push("PROBE_WOULD_WAIT_INVALID");
  }
  if (pendingProbe) {
    if (hasOwn(pp, "ownerWindowElapsed") && typeof pp.ownerWindowElapsed !== "boolean") {
      issues.push("PENDING_PROBE_WINDOW_INVALID");
    }
    if (hasOwn(pp, "offerLapsedEarlier") && typeof pp.offerLapsedEarlier !== "boolean") {
      issues.push("PENDING_PROBE_OFFER_INVALID");
    }
    if (hasOwn(pp, "trigger") && !["none", ...EXPIRY_TRIGGERS].includes(pp.trigger)) {
      issues.push("PENDING_PROBE_TRIGGER_INVALID");
    }
  }
  if (issues.length > 0) {
    return withV03Base({
      ...baseDefaults(),
      side: "bcn_audit",
      verdict: "input_invalid",
      reason: "input_malformed",
      issues,
      requestKey: nonEmpty(input.requestKey) ? input.requestKey : null,
      keyState: "none",
    });
  }
  const events = input.events;
  const eventIssues = [];
  const timeRe = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
  const stringAmount = (v) => nonEmpty(v) && /^[0-9]+$/.test(v);
  const needText = (ev, field, tag) => {
    if (!nonEmpty(ev[field])) eventIssues.push(`${tag}_${field.toUpperCase()}_INVALID`);
  };
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!isObject(ev)) {
      eventIssues.push(`AUDIT_${i}_NOT_OBJECT`);
      continue;
    }
    if (!nonEmpty(ev.event)) {
      eventIssues.push(`AUDIT_${i}_EVENT_INVALID`);
      continue;
    }
    if (!AUDIT_ALL_EVENTS.includes(ev.event)) continue; // other log events are ignored and counted
    const tag = `AUDIT_${i}_${ev.event.toUpperCase()}`;
    if (typeof ev.time !== "string" || !timeRe.test(ev.time)) eventIssues.push(`AUDIT_${i}_TIME_INVALID`);
    if (typeof ev.prev !== "string") eventIssues.push(`AUDIT_${i}_PREV_INVALID`);
    if (!nonEmpty(ev.h)) eventIssues.push(`AUDIT_${i}_HASH_INVALID`);
    needText(ev, "id", tag);
    if (ev.event === "refused" || ev.event === "pending") {
      needText(ev, "address", tag);
      needText(ev, "why", tag);
      if (!hasOwn(ev, "reason") || typeof ev.reason !== "string") eventIssues.push(`${tag}_REASON_INVALID`);
      if (!stringAmount(ev.amount)) eventIssues.push(`${tag}_AMOUNT_INVALID`);
    } else if (ev.event === "sent") {
      needText(ev, "address", tag);
      needText(ev, "tx", tag);
      needText(ev, "by", tag);
      if (!stringAmount(ev.amount)) eventIssues.push(`${tag}_AMOUNT_INVALID`);
      if (!stringAmount(ev.fee)) eventIssues.push(`${tag}_FEE_INVALID`);
    } else if (ev.event === "failed") {
      needText(ev, "why", tag);
      if (typeof ev.unknown !== "boolean") eventIssues.push(`${tag}_UNKNOWN_INVALID`);
      if (!hasOwn(ev, "tx") || !(ev.tx === null || nonEmpty(ev.tx))) eventIssues.push(`${tag}_TX_INVALID`);
    } else if (ev.event === "reconciled") {
      if (!hasOwn(ev, "why") || !(ev.why === null || typeof ev.why === "string")) {
        eventIssues.push(`${tag}_WHY_INVALID`);
      }
      if (ev.status === "failed" && !nonEmpty(ev.why)) eventIssues.push(`${tag}_WHY_INVALID`);
      if (!["sent", "failed"].includes(ev.status)) eventIssues.push(`${tag}_STATUS_INVALID`);
      if (!hasOwn(ev, "tx") || !(ev.tx === null || nonEmpty(ev.tx))) eventIssues.push(`${tag}_TX_INVALID`);
    } else if (ev.event === "approved") {
      if (ev.by !== "owner") eventIssues.push(`${tag}_BY_NOT_OWNER_CLI`);
    } else if (ev.event === "rejected") {
      if (ev.by !== "owner") eventIssues.push(`${tag}_BY_NOT_OWNER_CLI`);
      if (!hasOwn(ev, "why") || typeof ev.why !== "string") eventIssues.push(`${tag}_WHY_INVALID`);
    } else if (ev.event === "expired") {
      if (hasOwn(ev, "why") && !(ev.why === null || typeof ev.why === "string")) {
        eventIssues.push(`${tag}_WHY_INVALID`);
      }
    }
  }
  if (eventIssues.length > 0) return auditMalformed(input, eventIssues, events.length);

  const chain = verifyEventObjects(events);
  const st = {
    keyState: "free",
    callerKeyStored: false,
    keyBound: false,
    visible: false,
    refusalClass: "none",
    authorizationExists: null,
    paymentsCreated: 0,
    amountCounted: false,
    reconcileRequired: false,
    transactionHash: null,
    reason: "key_free_no_payment",
    ignoredEvents: 0,
    pathEventCount: 0,
    rowId: null,
  };
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!AUDIT_ALL_EVENTS.includes(ev.event)) {
      st.ignoredEvents += 1;
      continue;
    }
    if (AUDIT_LIFECYCLE_EVENTS.includes(ev.event)) {
      // lifecycle events still belong to the audit path; count them below
    }
    st.pathEventCount += 1;
    if (ev.event === "refused") {
      if (st.keyState !== "free") {
        return auditMalformed(input, [`AUDIT_${i}_REFUSED_AFTER_KEY_HELD`], events.length);
      }
      st.keyState = "free";
      st.callerKeyStored = false;
      st.keyBound = false;
      st.visible = false;
      st.refusalClass = "pre_authorization";
      st.authorizationExists = false;
      st.paymentsCreated = 0;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.rowId = ev.id;
      st.reason = "pre_authorization_refusal_row_stored_without_caller_key";
    } else if (ev.event === "pending") {
      if (st.keyState !== "free") {
        return auditMalformed(input, [`AUDIT_${i}_PENDING_ON_NON_FREE_KEY`], events.length);
      }
      st.keyState = "pending_owner";
      st.callerKeyStored = true;
      st.keyBound = true;
      st.visible = true;
      st.authorizationExists = null;
      st.paymentsCreated = 1;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.rowId = ev.id;
      st.reason = "pending_row_stores_caller_key_awaits_owner";
    } else if (ev.event === "approved") {
      if (st.keyState !== "pending_owner") {
        return auditMalformed(input, [`AUDIT_${i}_APPROVED_WITHOUT_PENDING`], events.length);
      }
      st.keyState = "sending";
      st.callerKeyStored = true;
      st.keyBound = true;
      st.visible = true;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.amountCounted = true;
      st.reconcileRequired = false;
      st.reason = "owner_cli_approved_row_now_sending";
    } else if (ev.event === "rejected") {
      if (st.keyState !== "pending_owner") {
        return auditMalformed(input, [`AUDIT_${i}_REJECTED_WITHOUT_PENDING`], events.length);
      }
      st.keyState = "rejected_bound";
      st.callerKeyStored = true;
      st.keyBound = true;
      st.visible = false;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.reason = "owner_rejected_key_stays_bound_invoice_rule_released";
    } else if (ev.event === "expired") {
      if (st.keyState !== "pending_owner") {
        return auditMalformed(input, [`AUDIT_${i}_EXPIRED_WITHOUT_PENDING`], events.length);
      }
      st.keyState = "expired_bound";
      st.callerKeyStored = true;
      st.keyBound = true;
      st.visible = false;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.reason =
        ev.why === "x402 offer expired before approval"
          ? "x402_offer_expired_before_approval_key_stays_bound"
          : "pending_expired_key_stays_bound_invoice_rule_released";
    } else if (ev.event === "sent") {
      if (!["free", "pending_owner", "sending"].includes(st.keyState)) {
        return auditMalformed(input, [`AUDIT_${i}_SENT_WITHOUT_PENDING_OR_FREE_KEY`], events.length);
      }
      st.keyState = "sent_unsettled";
      st.callerKeyStored = true;
      st.keyBound = true;
      st.visible = true;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.amountCounted = true;
      st.reconcileRequired = true;
      st.transactionHash = ev.tx;
      st.rowId = ev.id;
      st.reason = "sent_broadcast_unsettled_counted";
    } else if (ev.event === "failed") {
      if (!["free", "pending_owner", "sending", "sent_unsettled"].includes(st.keyState)) {
        return auditMalformed(input, [`AUDIT_${i}_FAILED_ON_INVALID_KEY_STATE`], events.length);
      }
      st.callerKeyStored = true;
      st.keyBound = true;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.rowId = ev.id;
      if (ev.unknown === true) {
        st.keyState = "sending";
        st.visible = true;
        st.amountCounted = true;
        st.reconcileRequired = true;
        st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
        st.reason = "failed_unknown_true_stays_sending_counted";
      } else {
        st.keyState = "failed_bound";
        st.visible = false;
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
        st.reason = "failed_unknown_false_key_stays_bound";
      }
    } else if (ev.event === "reconciled") {
      if (!["sending", "sent_unsettled"].includes(st.keyState)) {
        return auditMalformed(input, [`AUDIT_${i}_RECONCILED_WITHOUT_SENDING_RECORD`], events.length);
      }
      st.callerKeyStored = true;
      st.keyBound = true;
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
      st.rowId = ev.id;
      if (ev.status === "sent") {
        st.keyState = "settled";
        st.visible = true;
        st.amountCounted = true;
        st.reconcileRequired = false;
        st.reason = "reconciled_sent_settled";
      } else {
        st.keyState = "released_failed";
        st.visible = false;
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.reason = "reconciled_failed_released_key_stays_bound";
      }
    }
  }

  let lazyExpiryTriggered = false;
  let lazyExpiryTrigger = null;
  let pendingExpiryReason = null;
  let lazyExpiryEventAdded = false;
  let pendingVisibleUntilNextTrigger = false;

  const ownerWindowElapsed = pp.ownerWindowElapsed === true;
  const offerLapsedEarlier = pp.offerLapsedEarlier === true;

  const expirePending = (trigger) => {
    st.keyState = "expired_bound";
    st.callerKeyStored = true;
    st.keyBound = true;
    st.visible = false;
    st.authorizationExists = true;
    st.paymentsCreated = 1;
    st.amountCounted = false;
    st.reconcileRequired = false;
    lazyExpiryTriggered = true;
    lazyExpiryTrigger = trigger;
    lazyExpiryEventAdded = true;
    pendingVisibleUntilNextTrigger = false;
    pendingExpiryReason = offerLapsedEarlier
      ? "x402_offer_expired_before_approval"
      : "approval_window_elapsed_lazy_expiry";
    st.reason = offerLapsedEarlier
      ? "x402_offer_expired_before_approval_key_stays_bound"
      : "pending_expired_key_stays_bound_invoice_rule_released";
  };

  const pendingElapsed = ownerWindowElapsed || offerLapsedEarlier;
  if (st.keyState === "pending_owner" && pendingElapsed) {
    const trigger = hasOwn(pp, "trigger") ? pp.trigger : "none";
    if (EXPIRY_TRIGGERS.includes(trigger)) {
      expirePending(trigger);
    } else {
      pendingVisibleUntilNextTrigger = true;
      pendingExpiryReason = offerLapsedEarlier
        ? "x402_offer_lapsed_waiting_for_status_list_approve_fetch_call"
        : "approval_window_elapsed_waiting_for_status_list_approve_fetch_call";
      st.reason = pendingExpiryReason;
    }
  }

  let retryOutcome = null;
  let newPaymentAllowed = false;
  let newPaymentRule = "none";
  let retryRowId = null;
  let retryReturnedStatus = null;
  let retrySendsNewPayment = null;
  let retryWritesNewRow = null;
  let retryWritesNewAuditEvent = null;
  let retryRefusedReason = null;
  let freshKeyBlockedBySameInvoice = null;
  let retryStoresRefusedRowWithoutKey = null;
  let retryCreatesPendingRow = null;
  let invoiceRuleMatched = null;
  let sameInvoice = null;
  let repeatInvoice = null;
  let waitingRows = null;
  let maxPending = null;
  let newPaymentWouldWait = null;
  let probeKind = null;
  let decisionActor = null;
  let decisionAllowed = null;
  let decisionAuditEvent = null;

  const validState = st.keyState !== "none";
  const keyReusable = st.keyState === "free";
  const freshMayStart = validState;
  if (keyReusable) newPaymentRule = "same_key_allowed";
  else if (validState) newPaymentRule = "fresh_key_required";

  if (probe) {
    probeKind = pr.kind;
    decisionActor = hasOwn(pr, "actor") ? pr.actor : "agent_mcp";
    repeatInvoice = pr.repeatInvoice === true;
    waitingRows = hasOwn(pr, "waitingRows") ? pr.waitingRows : 0;
    maxPending = hasOwn(pr, "maxPending") ? pr.maxPending : 20;
    const addressMatches = !hasOwn(pr, "address") || pr.address === "same";
    const hasPaymentId = pr.paymentId === "nonempty";
    const wouldWait = pr.wouldWait !== false;
    newPaymentWouldWait = wouldWait;

    if (pr.kind === "approve" || pr.kind === "reject") {
      if (decisionActor !== "owner_cli") {
        decisionAllowed = false;
        retryOutcome =
          pr.kind === "approve" ? "mcp_cannot_approve_owner_cli_only" : "mcp_cannot_reject_owner_cli_only";
      } else if (pr.kind === "approve") {
        if (st.keyState === "pending_owner" && pendingElapsed) expirePending("approve");
        if (st.keyState === "pending_owner") {
          st.keyState = "sending";
          st.callerKeyStored = true;
          st.keyBound = true;
          st.visible = true;
          st.authorizationExists = true;
          st.paymentsCreated = 1;
          st.amountCounted = true;
          st.reconcileRequired = false;
          st.reason = "owner_cli_approved_row_now_sending";
          decisionAllowed = true;
          decisionAuditEvent = "approved";
          retryOutcome = "owner_cli_approved_now_sending";
        } else if (lazyExpiryTriggered) {
          decisionAllowed = false;
          retryOutcome = "approve_failed_after_lazy_expiry";
        } else {
          decisionAllowed = false;
          retryOutcome = "approve_failed_not_pending";
        }
      } else if (st.keyState === "pending_owner") {
        st.keyState = "rejected_bound";
        st.callerKeyStored = true;
        st.keyBound = true;
        st.visible = false;
        st.authorizationExists = true;
        st.paymentsCreated = 1;
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.reason = "owner_rejected_key_stays_bound_invoice_rule_released";
        decisionAllowed = true;
        decisionAuditEvent = "rejected";
        retryOutcome = "owner_cli_rejected_key_stays_bound";
      } else {
        decisionAllowed = false;
        retryOutcome = "reject_failed_not_pending";
      }
    } else if (pr.kind === "status" || pr.kind === "list" || pr.kind === "fetch") {
      if (st.keyState === "pending_owner" && pendingElapsed) expirePending(pr.kind);
      retryOutcome = lazyExpiryTriggered
        ? `${pr.kind}_call_lazy_expired_pending`
        : `${pr.kind}_call_no_pending_change`;
    } else if (pr.kind === "pay") {
      const sameKey = pr.requestKey === "same";
      sameInvoice = addressMatches && hasPaymentId && !repeatInvoice;
      if (sameKey && st.keyBound && st.rowId !== null) {
        retryOutcome = "same_key_returns_existing_row_no_send_no_audit";
        retryRowId = st.rowId;
        retryReturnedStatus = statusLabel(st.keyState);
        retrySendsNewPayment = false;
        retryWritesNewRow = false;
        retryWritesNewAuditEvent = false;
        newPaymentAllowed = false;
        invoiceRuleMatched = false;
        freshKeyBlockedBySameInvoice = false;
      } else if (
        !sameKey &&
        st.visible &&
        addressMatches &&
        hasPaymentId &&
        !repeatInvoice
      ) {
        invoiceRuleMatched = true;
        freshKeyBlockedBySameInvoice = true;
        retryOutcome = "fresh_key_same_invoice_returns_existing_row_no_send_no_audit";
        retryRowId = st.rowId;
        retryReturnedStatus = statusLabel(st.keyState);
        retrySendsNewPayment = false;
        retryWritesNewRow = false;
        retryWritesNewAuditEvent = false;
        newPaymentAllowed = false;
      } else {
        invoiceRuleMatched = false;
        freshKeyBlockedBySameInvoice = false;
        if (wouldWait && waitingRows >= maxPending) {
          retryOutcome = "waiting_cap_refuses_new_payment";
          retryRefusedReason = "max_pending_waiting_cap";
          newPaymentAllowed = false;
          retrySendsNewPayment = false;
          retryCreatesPendingRow = false;
          retryWritesNewRow = true;
          retryStoresRefusedRowWithoutKey = true;
          retryWritesNewAuditEvent = true;
        } else if (wouldWait) {
          retryOutcome = "new_pending_row_under_ordinary_rules";
          newPaymentAllowed = true;
          retrySendsNewPayment = false;
          retryCreatesPendingRow = true;
          retryWritesNewRow = true;
          retryWritesNewAuditEvent = true;
        } else {
          retryOutcome = "new_payment_ordinary_rules_immediate_sending";
          newPaymentAllowed = true;
          retrySendsNewPayment = true;
          retryCreatesPendingRow = false;
          retryWritesNewRow = true;
          retryWritesNewAuditEvent = true;
        }
      }
    }
  }

  const out = withV03Base({
    ...baseDefaults(),
    side: "bcn_audit",
    verdict: st.keyState,
    reason: st.reason,
    issues: [],
    requestKey: input.requestKey,
    keyState: st.keyState,
    keyReusable,
    refusalClass: st.refusalClass,
    authorizationExists: st.authorizationExists,
    paymentsCreated: st.paymentsCreated,
    amountCountedInRollingLimit: st.amountCounted,
    reconcileRequired: st.reconcileRequired,
    transactionHash: st.transactionHash,
    eventCount: st.pathEventCount,
    ignoredEvents: st.ignoredEvents,
    retryOutcome,
    newPaymentRule,
    newPaymentAllowed,
    freshKeyMayStartNewPayment: freshMayStart,
    noopChecksProvided: noopChecks,
    noopChecksVisibleInLog: 0,
    pollCountRecoverableFromLog: false,
    auditHashChainFieldsPresent: true,
    auditHashChainVerified: false,
    realHeldSequence: false,
    callerKeyStored: st.callerKeyStored,
    keyBound: st.keyBound,
    pendingVisibleToInvoiceRule: st.visible,
    pendingVisibleUntilNextTrigger,
    lazyExpiryTriggered,
    lazyExpiryTrigger: lazyExpiryTriggered ? lazyExpiryTrigger : null,
    pendingExpiryReason,
    lazyExpiryEventAdded,
    invoiceRuleMatched,
    sameInvoice,
    repeatInvoice,
    waitingRows,
    maxPending,
    newPaymentWouldWait,
    retryRowId,
    retryReturnedStatus,
    retrySendsNewPayment,
    retryWritesNewRow,
    retryWritesNewAuditEvent,
    retryRefusedReason,
    freshKeyBlockedBySameInvoice,
    retryStoresRefusedRowWithoutKey,
    retryCreatesPendingRow,
    probeKind,
    decisionActor,
    decisionAllowed,
    decisionAuditEvent,
    ownerCliOnly: true,
    mcpCanApproveOrReject: false,
    chainRecords: chain.records,
    chainHead: chain.head,
    chainIntact: chain.intact,
    chainProblems: chain.problems,
    syntheticChainIntact: chain.intact,
  });
  return out;
}

function evaluateBcnChain(input) {
  const issues = [];
  if (!nonEmpty(input.logText) && typeof input.logText !== "string") issues.push("LOG_TEXT_INVALID");
  let anchors = [];
  if (hasOwn(input, "anchors") && input.anchors !== undefined && input.anchors !== null) {
    if (!Array.isArray(input.anchors)) issues.push("ANCHORS_NOT_ARRAY");
    else {
      for (let i = 0; i < input.anchors.length; i += 1) {
        const a = input.anchors[i];
        if (!isObject(a) || !isNonNegInt(a.lineNumber) || a.lineNumber < 1 || !/^[0-9a-f]{64}$/.test(a.headHex ?? "")) {
          issues.push(`ANCHOR_${i}_INVALID`);
        }
      }
      anchors = input.anchors;
    }
  }
  if (issues.length > 0) {
    return withV03Base({
      ...baseDefaults(),
      side: "bcn_audit_chain",
      verdict: "input_invalid",
      reason: "input_malformed",
      issues,
      auditHashChainFieldsPresent: false,
    });
  }
  const normalizedText = input.logText.replace(/\r\n/g, "\n");
  const rawLines = normalizedText.split("\n");
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") rawLines.pop();
  let prev = ZERO64;
  let records = 0;
  const problems = [];
  const lineHeads = {};
  const recordLines = [];
  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const lineNo = idx + 1;
    const line = rawLines[idx];
    if (line.trim() === "") continue;
    records += 1;
    recordLines.push(lineNo);
    let rec = null;
    try {
      rec = JSON.parse(line);
    } catch {
      problems.push(`line ${lineNo}: not JSON`);
      prev = sha256Hex(line);
      lineHeads[lineNo] = prev;
      continue;
    }
    if (!isObject(rec)) {
      prev = sha256Hex(line);
      lineHeads[lineNo] = prev;
      continue;
    }
    if (!hasOwn(rec, "h")) {
      prev = sha256Hex(line);
      lineHeads[lineNo] = prev;
      continue;
    }
    if (rec.prev !== prev) {
      problems.push(`line ${lineNo}: 'prev' does not match the line before (deleted or moved lines)`);
    }
    let recomputed = null;
    try {
      recomputed = auditHash(rec);
    } catch {
      recomputed = null;
    }
    if (recomputed !== rec.h) {
      problems.push(`line ${lineNo}: content does not match its hash (edited)`);
    }
    prev = typeof rec.h === "string" ? rec.h : prev;
    lineHeads[lineNo] = prev;
  }
  const sortedAnchors = [...anchors].sort((a, b) => a.lineNumber - b.lineNumber);
  const lastAnchor = sortedAnchors.length > 0 ? sortedAnchors[sortedAnchors.length - 1] : null;
  let anchorMatchesLineHead = null;
  let anchorCoversThroughLine = null;
  let uncoveredAfterAnchor = null;
  if (lastAnchor) {
    const headAtLine = hasOwn(lineHeads, lastAnchor.lineNumber) ? lineHeads[lastAnchor.lineNumber] : null;
    anchorMatchesLineHead = headAtLine !== null && headAtLine === lastAnchor.headHex;
    if (anchorMatchesLineHead) {
      anchorCoversThroughLine = lastAnchor.lineNumber;
      uncoveredAfterAnchor = recordLines.filter((n) => n > lastAnchor.lineNumber).length;
    } else {
      anchorCoversThroughLine = null;
      uncoveredAfterAnchor = records;
    }
  }
  const intact = problems.length === 0;
  return withV03Base({
    ...baseDefaults(),
    side: "bcn_audit_chain",
    verdict: intact ? "chain_intact" : "chain_broken",
    reason: "caller_supplied_synthetic_chain_checked",
    issues: [],
    auditHashChainFieldsPresent: true,
    auditHashChainVerified: false,
    realHeldSequence: false,
    chainRecords: records,
    chainHead: prev,
    chainIntact: intact,
    chainProblems: problems.slice(0, 20),
    syntheticChainIntact: intact,
    notaryAnchored: anchors.length > 0,
    lastAnchor,
    anchorMatchesLineHead,
    anchorCoversThroughLine,
    uncoveredAfterAnchor,
    wholeFileCompletenessProvedByChainAlone: false,
  });
}

export function evaluateReplayKeyV03(input = {}) {
  if (!isObject(input)) {
    return withV03Base({
      ...baseDefaults(),
      verdict: "input_invalid",
      reason: "input_malformed",
      issues: ["INPUT_NOT_OBJECT"],
      keyState: "none",
    });
  }
  if (input.side === "seller") {
    return withV03Base(evaluateReplayKeyV02(input));
  }
  if (input.side === "bcn_audit") return evaluateBcnAudit(input);
  if (input.side === "bcn_audit_chain") return evaluateBcnChain(input);
  return withV03Base({
    ...baseDefaults(),
    verdict: "input_invalid",
    reason: "side_invalid",
    issues: ["SIDE_INVALID"],
    keyState: "none",
  });
}

function countBy(values) {
  const out = {};
  for (const v of values) {
    if (typeof v === "string") out[v] = (out[v] ?? 0) + 1;
  }
  return out;
}

export function branchSummary(report) {
  const results = Array.isArray(report?.cases) ? report.cases.map((c) => c.result ?? {}) : [];
  const sellers = results.filter((r) => r.side === "seller");
  const audits = results.filter((r) => r.side === "bcn_audit");
  const chains = results.filter((r) => r.side === "bcn_audit_chain");
  const defectRows = sellers.filter(
    (r) =>
      r.secondWalletServedFirstBody === true ||
      r.storedBodyServedForDifferentBody === true ||
      r.differentTermsReplayed === true,
  ).length;
  return {
    rows: results.length,
    sellerRows: sellers.length,
    bcnRows: audits.length,
    bcnChainRows: chains.length,
    rowsByVerdict: countBy(results.map((r) => r.verdict)),
    sellerIdentityModes: countBy(sellers.map((r) => r.identityMode)),
    sellerReplayHits: sellers.filter((r) => r.replay === true).length,
    sellerConflicts409: sellers.filter((r) => r.httpStatus === 409).length,
    sellerInputInvalid: sellers.filter((r) => r.verdict === "input_invalid").length,
    sellerDefectRows: defectRows,
    secondWalletServedFirstBody: sellers.filter((r) => r.secondWalletServedFirstBody === true).length,
    storedBodyServedForDifferentBody: sellers.filter((r) => r.storedBodyServedForDifferentBody === true).length,
    differentTermsReplayed: sellers.filter((r) => r.differentTermsReplayed === true).length,
    legitimateRetryRefused: sellers.filter((r) => r.legitimateRetryRefused === true).length,
    bcnKeyStates: countBy(audits.map((r) => r.keyState)),
    bcnPreAuthorizationRefusals: audits.filter((r) => r.refusalClass === "pre_authorization").length,
    bcnIgnoredEvents: audits.reduce((n, r) => n + (r.ignoredEvents ?? 0), 0),
    bcnAuditMalformed: audits.filter((r) => r.verdict === "audit_event_malformed").length,
    bcnPendingKeyStored: audits.filter((r) => r.callerKeyStored === true).length,
    bcnLazyExpiries: audits.filter((r) => r.lazyExpiryTriggered === true).length,
    bcnInvoiceRuleHits: audits.filter((r) => r.invoiceRuleMatched === true).length,
    bcnSameKeyNoAuditReturns: audits.filter((r) => r.retryOutcome === "same_key_returns_existing_row_no_send_no_audit").length,
    bcnMcpDecisionsForbidden: audits.filter((r) => r.mcpCanApproveOrReject === false && r.decisionAllowed === false && r.decisionActor === "agent_mcp").length,
    bcnRealHeldSequences: audits.filter((r) => r.realHeldSequence === true).length + chains.filter((r) => r.realHeldSequence === true).length,
    bcnHashChainVerified:
      audits.filter((r) => r.auditHashChainVerified === true).length + chains.filter((r) => r.auditHashChainVerified === true).length,
    bcnSyntheticChainsIntact: chains.filter((r) => r.syntheticChainIntact === true).length,
    bcnChainBrokenRows: chains.filter((r) => r.verdict === "chain_broken").length,
    bcnPollCountRecoverable: audits.filter((r) => r.pollCountRecoverableFromLog === true).length,
    automaticChecksObserved: 0,
    textIgnoredRows: results.filter((r) => r.textIgnored === true).length,
  };
}

export function runPacketV03(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateReplayKeyV03(vector.input);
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

function main(argv) {
  const idx = argv.indexOf("--packet");
  const packetPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!packetPath) {
    process.stderr.write("usage: replay-key-v03.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("replay-key-v03: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  const report = runPacketV03(packet);
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.failed === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
