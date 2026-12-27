#!/usr/bin/env node
/**
 * replay-key.mjs -- CG-X402-REPLAY-KEY/1, packet cut v0.1.
 *
 * Two boundaries from the x402 #4198 thread (Bytecoin bcn-pay data point,
 * Selliksss's refusal split, minia2auk's request-binding replay finding):
 *
 * Caller side: a local request_key is freed only by a refusal that arrives
 * before any authorization exists (owner rules refuse before a transaction is
 * built). Once the rules pass, the key is bound for good before the
 * transaction is built. A refusal that arrives when an authorization exists
 * keeps the key bound, counts the amount and needs reconciliation, whatever
 * the answer was called. Wallet error code: failed, key stays bound, a fresh
 * key is needed. No answer: sending, counted, reconciled, fresh key blocked.
 *
 * Seller side: payment-identifier replay binds key = id + "|" + method + " "
 * + path and fingerprint = sha256(PAYMENT-SIGNATURE bytes) + ":" +
 * sha256(body). Same id and same request inside the TTL replays the stored
 * response with no re-verification, no debit and no signer recovery. Same id
 * with a different method/path/body/signature bytes is 409, never a copy of
 * the cached body. The paymentId-only quickstart cache serves the cached body
 * to a different request and is graded as a defect row. The replay path binds
 * to the proof (payerOnReplay bound_to_proof), not to an inferred payer.
 *
 * What this is NOT: a SQLite database, wallet, HTTP server, replay cache,
 * node or chain client, ledger or safety proof. Evidence is caller-supplied.
 * It makes no network call and stores nothing. VERIFIED != SAFE; PASS != SAFE.
 *
 * Usage:
 *   node packages/x402/replay-key.mjs --packet spec/x402-replay-key-v0.1.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-REPLAY-KEY/1";
export const PACKET_ID = "x402-replay-key-v0.1";
export const CALLER_EVENT_KINDS = Object.freeze([
  "refusal",
  "bind",
  "wallet_error",
  "no_answer",
  "accepted",
  "settled",
  "reconcile",
]);
export const CACHE_MODES = Object.freeze(["request_bound", "payment_id_only"]);
export const VERIFICATIONS = Object.freeze(["verified", "unknown_transaction", "invalid"]);
export const RETRY_KEYS = Object.freeze(["same", "fresh"]);
export const KEY_SCOPE = Object.freeze({
  namespace: "one_owner_one_agent_local_db",
  requestKeySentToSeller: false,
  sharedNamespaceExhaustion: false,
});
export const SELLER_SCOPE = Object.freeze({
  payerIdentity: "bound_to_proof",
  replayPathRecoversSigner: false,
  idNamespace: "paid_transaction_plus_caller_id",
  rowWrittenAfterVerifiedAndDebited: true,
});
export const BOUNDARY =
  "Caller-supplied lifecycle events and one supplied seller request/prior row. No SQLite transaction, wallet, HTTP server, replay cache, node or chain lookup, payment or debit. The caller key is local and never sent to the seller; the seller replay path binds to the proof, not to an inferred payer. VERIFIED != SAFE; PASS != SAFE.";

const UNRESOLVED_STATES = Object.freeze(["bound", "sending", "accepted", "post_authorization_refusal_pending"]);
const FRESH_KEY_STATES = Object.freeze(["free", "failed_bound", "released_failed", "settled"]);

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

function isNonNegInt(v) {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function fingerprintOf(request) {
  return sha256Hex(request.signatureBytes) + ":" + sha256Hex(request.body);
}

function baseResult() {
  return {
    spec: SPEC,
    side: null,
    verdict: "input_invalid",
    reason: "input_malformed",
    issues: [],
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
    retryOutcome: null,
    newPaymentAllowed: false,
    freshKeyMayStartNewPayment: false,
    newPaymentRule: "none",
    keyScope: { ...KEY_SCOPE },
    cacheMode: null,
    httpStatus: null,
    conflict: false,
    replay: false,
    storedResponseServed: null,
    responseMatchesRequest: null,
    requestBindingChecked: false,
    fingerprintChecked: false,
    signerRecoveredOnReplay: null,
    payerOnReplay: null,
    replayWindowSeconds: null,
    remainingTtlSeconds: null,
    replayExpired: false,
    verificationRequired: false,
    unknownTxCheckPerformed: null,
    rowWritten: false,
    debitedUnits: 0,
    sellerScope: { ...SELLER_SCOPE },
    textIgnored: true,
    boundary: BOUNDARY,
  };
}

function callerInvalid(base, issues, requestKey) {
  return {
    ...base,
    side: "caller",
    verdict: "input_invalid",
    reason: "input_malformed",
    issues,
    requestKey: nonEmpty(requestKey) ? requestKey : null,
    keyState: "none",
  };
}

function callerMalformed(working, issues) {
  return {
    ...working,
    verdict: "event_malformed",
    reason: "event_malformed",
    keyState: "none",
    keyReusable: false,
    retryOutcome: null,
    newPaymentAllowed: false,
    freshKeyMayStartNewPayment: false,
    newPaymentRule: "none",
    paymentsCreated: 0,
    amountCountedInRollingLimit: false,
    reconcileRequired: false,
    transactionHash: null,
    issues,
  };
}

function evaluateCaller(input, base) {
  const requestKeyIssues = [];
  if (!nonEmpty(input.requestKey)) requestKeyIssues.push("REQUEST_KEY_INVALID");
  if (!Array.isArray(input.events)) requestKeyIssues.push("EVENTS_NOT_ARRAY");
  let retryKey = null;
  if (hasOwn(input, "retry") && input.retry !== undefined && input.retry !== null) {
    if (!isObject(input.retry) || !RETRY_KEYS.includes(input.retry.requestKey)) {
      requestKeyIssues.push("RETRY_KEY_INVALID");
    } else {
      retryKey = input.retry.requestKey;
    }
  }
  if (requestKeyIssues.length > 0) return callerInvalid(base, requestKeyIssues, input.requestKey);

  const events = input.events;
  const eventIssues = [];
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!isObject(ev)) {
      eventIssues.push(`EVENT_${i}_NOT_OBJECT`);
      continue;
    }
    if (!CALLER_EVENT_KINDS.includes(ev.kind)) {
      eventIssues.push(`EVENT_${i}_KIND_INVALID`);
      continue;
    }
    if (ev.kind === "refusal") {
      if (!hasOwn(ev, "authorizationExists")) eventIssues.push(`EVENT_${i}_AUTHORIZATION_EXISTS_MISSING`);
      else if (typeof ev.authorizationExists !== "boolean") eventIssues.push(`EVENT_${i}_AUTHORIZATION_EXISTS_INVALID`);
      if (hasOwn(ev, "reason") && ev.reason !== undefined && ev.reason !== null && typeof ev.reason !== "string") {
        eventIssues.push(`EVENT_${i}_REASON_INVALID`);
      }
    }
    if (ev.kind === "wallet_error") {
      if (hasOwn(ev, "errorCode") && ev.errorCode !== undefined && ev.errorCode !== null && typeof ev.errorCode !== "string") {
        eventIssues.push(`EVENT_${i}_ERROR_CODE_INVALID`);
      }
      if (hasOwn(ev, "text") && typeof ev.text !== "string") eventIssues.push(`EVENT_${i}_TEXT_INVALID`);
      if (hasOwn(ev, "transactionHash") && ev.transactionHash !== undefined && ev.transactionHash !== null && !nonEmpty(ev.transactionHash)) {
        eventIssues.push(`EVENT_${i}_TRANSACTION_HASH_INVALID`);
      }
    }
    if (ev.kind === "no_answer") {
      if (hasOwn(ev, "text") && typeof ev.text !== "string") eventIssues.push(`EVENT_${i}_TEXT_INVALID`);
      if (hasOwn(ev, "transactionHash") && ev.transactionHash !== undefined && ev.transactionHash !== null && !nonEmpty(ev.transactionHash)) {
        eventIssues.push(`EVENT_${i}_TRANSACTION_HASH_INVALID`);
      }
    }
    if (ev.kind === "accepted" || ev.kind === "settled") {
      if (hasOwn(ev, "receipt") && ev.receipt !== undefined && ev.receipt !== null && typeof ev.receipt !== "string") {
        eventIssues.push(`EVENT_${i}_RECEIPT_INVALID`);
      }
    }
    if (ev.kind === "reconcile") {
      if (!["found", "not_found_after_wait"].includes(ev.outcome)) eventIssues.push(`EVENT_${i}_RECONCILE_OUTCOME_INVALID`);
    }
  }
  if (eventIssues.length > 0) return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, eventIssues);

  const st = {
    keyState: "free",
    refusalClass: "none",
    authorizationExists: null,
    paymentsCreated: 0,
    amountCounted: false,
    reconcileRequired: false,
    transactionHash: null,
    reason: "key_free_no_payment",
  };
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (ev.kind === "refusal") {
      if (ev.authorizationExists === false) {
        if (st.keyState !== "free") {
          return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_PRE_AUTHORIZATION_REFUSAL_AFTER_BIND`]);
        }
        st.refusalClass = "pre_authorization";
        st.authorizationExists = false;
        st.reason = "pre_authorization_refusal_key_free";
      } else {
        if (st.keyState !== "bound") {
          return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_POST_AUTHORIZATION_REFUSAL_NEEDS_BOUND_KEY`]);
        }
        st.keyState = "post_authorization_refusal_pending";
        st.refusalClass = "post_authorization";
        st.authorizationExists = true;
        st.amountCounted = true;
        st.reconcileRequired = true;
        st.reason = "post_authorization_refusal_keeps_key_bound";
      }
    } else if (ev.kind === "bind") {
      if (st.keyState !== "free") {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_BIND_ON_NON_FREE_KEY`]);
      }
      st.keyState = "bound";
      st.paymentsCreated = 1;
      st.reason = "key_bound_before_transaction_built";
    } else if (ev.kind === "wallet_error") {
      if (st.keyState !== "bound") {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_WALLET_EVENT_WITHOUT_BOUND_KEY`]);
      }
      if (nonEmpty(ev.errorCode)) {
        st.keyState = "failed_bound";
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.reason = "wallet_error_failed_key_stays_bound";
      } else {
        st.keyState = "sending";
        st.amountCounted = true;
        st.reconcileRequired = true;
        st.reason = "wallet_error_without_code_is_unknown";
        if (nonEmpty(ev.transactionHash)) st.transactionHash = ev.transactionHash;
      }
    } else if (ev.kind === "no_answer") {
      if (st.keyState !== "bound") {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_BROADCAST_WITHOUT_BOUND_KEY`]);
      }
      st.keyState = "sending";
      st.amountCounted = true;
      st.reconcileRequired = true;
      st.reason = "no_answer_stays_sending_counted";
      if (nonEmpty(ev.transactionHash)) st.transactionHash = ev.transactionHash;
    } else if (ev.kind === "accepted") {
      if (st.keyState !== "bound") {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_ACCEPTED_WITHOUT_BOUND_KEY`]);
      }
      st.keyState = "accepted";
      st.amountCounted = true;
      st.reconcileRequired = false;
      st.reason = "accepted_holds_key";
    } else if (ev.kind === "settled") {
      if (!["bound", "accepted"].includes(st.keyState)) {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_SETTLED_NEEDS_BOUND_OR_ACCEPTED_KEY`]);
      }
      st.keyState = "settled";
      st.amountCounted = true;
      st.reconcileRequired = false;
      st.reason = "settled_key_stays_bound_replay_returns_stored_state";
    } else if (ev.kind === "reconcile") {
      if (!["sending", "post_authorization_refusal_pending"].includes(st.keyState)) {
        return callerMalformed({ ...base, side: "caller", requestKey: input.requestKey, eventCount: events.length }, [`EVENT_${i}_RECONCILE_WITHOUT_UNRESOLVED_RECORD`]);
      }
      if (ev.outcome === "found") {
        st.keyState = "settled";
        st.amountCounted = true;
        st.reconcileRequired = false;
        st.reason = "reconcile_found_settled";
      } else {
        st.keyState = "released_failed";
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.reason = "reconcile_not_found_after_wait_failed_key_stays_bound";
      }
    }
  }

  const keyReusable = st.keyState === "free";
  const freshKeyMayStartNewPayment = FRESH_KEY_STATES.includes(st.keyState);
  let newPaymentRule = "blocked_while_unresolved";
  if (keyReusable) newPaymentRule = "same_key_allowed";
  else if (freshKeyMayStartNewPayment) newPaymentRule = "fresh_key_required";
  let retryOutcome = null;
  if (retryKey !== null) {
    if (st.keyState === "free") retryOutcome = "fresh_attempt_allowed";
    else if (FRESH_KEY_STATES.includes(st.keyState)) {
      retryOutcome = retryKey === "same" ? "replay_existing_state" : "fresh_key_can_start_new_payment";
    } else if (UNRESOLVED_STATES.includes(st.keyState)) {
      retryOutcome = retryKey === "same" ? "replay_existing_state" : "blocked_unresolved_payment";
    }
  }
  const newPaymentAllowed = retryOutcome === "fresh_attempt_allowed" || retryOutcome === "fresh_key_can_start_new_payment";
  return {
    ...base,
    side: "caller",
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
    eventCount: events.length,
    retryOutcome,
    newPaymentAllowed,
    freshKeyMayStartNewPayment,
    newPaymentRule,
  };
}

function evaluateSeller(input, base) {
  const issues = [];
  if (!CACHE_MODES.includes(input.cacheMode)) issues.push("CACHE_MODE_INVALID");
  const request = isObject(input.request) ? input.request : null;
  if (!request) {
    issues.push("REQUEST_NOT_OBJECT");
  } else {
    for (const field of ["id", "method", "path", "signatureBytes"]) {
      if (!nonEmpty(request[field])) issues.push(`REQUEST_${field.toUpperCase()}_INVALID`);
    }
    if (typeof request.body !== "string") issues.push("REQUEST_BODY_INVALID");
  }
  if (!VERIFICATIONS.includes(input.verification)) issues.push("VERIFICATION_INVALID");
  const policy = isObject(input.policy) ? input.policy : null;
  let checks = null;
  if (!policy) {
    issues.push("POLICY_NOT_OBJECT");
  } else {
    if (!isNonNegInt(policy.replayTtlSeconds)) issues.push("POLICY_REPLAY_TTL_INVALID");
    if (!isObject(policy.unknownTxChecks)) {
      issues.push("POLICY_UNKNOWN_TX_CHECKS_INVALID");
    } else {
      checks = policy.unknownTxChecks;
      if (!isNonNegInt(checks.used)) issues.push("POLICY_UNKNOWN_TX_CHECKS_INVALID");
      if (!isNonNegInt(checks.limit) || checks.limit < 1) issues.push("POLICY_UNKNOWN_TX_CHECKS_INVALID");
    }
  }
  const prior = hasOwn(input, "prior") && input.prior !== undefined && input.prior !== null ? input.prior : null;
  if (prior !== null) {
    if (!isObject(prior)) {
      issues.push("PRIOR_NOT_OBJECT");
    } else {
      for (const field of ["id", "method", "path", "signatureBytes"]) {
        if (!nonEmpty(prior[field])) issues.push(`PRIOR_${field.toUpperCase()}_INVALID`);
      }
      if (typeof prior.body !== "string") issues.push("PRIOR_BODY_INVALID");
      const sr = prior.storedResponse;
      if (!isObject(sr) || !Number.isInteger(sr.status) || sr.status < 100 || sr.status > 599 || typeof sr.body !== "string") {
        issues.push("PRIOR_STORED_RESPONSE_INVALID");
      }
      if (!isNonNegInt(prior.debitedUnits) || prior.debitedUnits < 1) issues.push("PRIOR_DEBITED_UNITS_INVALID");
      if (!isNonNegInt(prior.ageSeconds)) issues.push("PRIOR_AGE_SECONDS_INVALID");
    }
  }
  if (issues.length > 0) {
    return {
      ...base,
      side: "seller",
      verdict: "input_invalid",
      reason: "input_malformed",
      issues,
      cacheMode: CACHE_MODES.includes(input.cacheMode) ? input.cacheMode : null,
      signerRecoveredOnReplay: null,
      payerOnReplay: null,
    };
  }

  const ttl = policy.replayTtlSeconds;
  const priorMatchesId = prior !== null && prior.id === request.id;
  const expired = priorMatchesId ? prior.ageSeconds >= ttl : false;
  const remaining = priorMatchesId ? Math.max(0, ttl - prior.ageSeconds) : null;
  const activePrior = priorMatchesId && !expired;
  const baseSeller = {
    ...base,
    side: "seller",
    issues: [],
    cacheMode: input.cacheMode,
    replayWindowSeconds: ttl,
    textIgnored: true,
  };

  if (activePrior) {
    const stored = { status: prior.storedResponse.status, body: prior.storedResponse.body };
    const sameRequest =
      prior.method === request.method &&
      prior.path === request.path &&
      prior.body === request.body &&
      prior.signatureBytes === request.signatureBytes;
    if (input.cacheMode === "payment_id_only") {
      const verdict = sameRequest ? "id_only_cache_hit_unbound" : "id_only_cache_serves_cached_body_for_different_request";
      return {
        ...baseSeller,
        verdict,
        reason: sameRequest ? "payment_id_only_cache_does_not_bind_request" : "quickstart_payment_id_only_cache_serves_cached_body_to_different_request",
        httpStatus: stored.status,
        conflict: false,
        replay: true,
        storedResponseServed: stored,
        responseMatchesRequest: sameRequest,
        requestBindingChecked: false,
        fingerprintChecked: false,
        signerRecoveredOnReplay: false,
        payerOnReplay: "bound_to_proof",
        remainingTtlSeconds: remaining,
        replayExpired: false,
        verificationRequired: false,
        unknownTxCheckPerformed: false,
        rowWritten: false,
        debitedUnits: 0,
      };
    }
    const keyMatches = prior.method === request.method && prior.path === request.path;
    const fpMatches = fingerprintOf(prior) === fingerprintOf(request);
    if (keyMatches && fpMatches) {
      return {
        ...baseSeller,
        verdict: "replay_hit_request_and_fingerprint_matched",
        reason: "stored_response_replayed_without_reverification_or_signer_recovery",
        httpStatus: stored.status,
        conflict: false,
        replay: true,
        storedResponseServed: stored,
        responseMatchesRequest: sameRequest,
        requestBindingChecked: true,
        fingerprintChecked: true,
        signerRecoveredOnReplay: false,
        payerOnReplay: "bound_to_proof",
        remainingTtlSeconds: remaining,
        replayExpired: false,
        verificationRequired: false,
        unknownTxCheckPerformed: false,
        rowWritten: false,
        debitedUnits: 0,
      };
    }
    const verdict = keyMatches ? "conflict_409_fingerprint_mismatch" : "conflict_409_request_binding_mismatch";
    const reason = keyMatches ? "same_id_and_request_binding_but_fingerprint_differs" : "same_id_different_method_or_path";
    return {
      ...baseSeller,
      verdict,
      reason,
      httpStatus: 409,
      conflict: true,
      replay: false,
      storedResponseServed: null,
      responseMatchesRequest: false,
      requestBindingChecked: true,
      fingerprintChecked: keyMatches,
      signerRecoveredOnReplay: false,
      payerOnReplay: null,
      remainingTtlSeconds: remaining,
      replayExpired: false,
      verificationRequired: false,
      unknownTxCheckPerformed: false,
      rowWritten: false,
      debitedUnits: 0,
    };
  }

  const expiredRow = expired;
  const tail = {
    ...baseSeller,
    replayExpired: expiredRow,
    remainingTtlSeconds: expiredRow ? 0 : null,
    verificationRequired: true,
    replay: false,
    conflict: false,
    storedResponseServed: null,
    responseMatchesRequest: null,
    requestBindingChecked: false,
    fingerprintChecked: false,
    signerRecoveredOnReplay: false,
    payerOnReplay: null,
  };
  if (input.verification === "verified") {
    return {
      ...tail,
      verdict: expiredRow ? "replay_expired_then_verified_store_row_after_debit" : "first_use_verified_store_row_after_debit",
      reason: expiredRow ? "ttl_elapsed_row_not_served_new_verification_and_debit" : "row_written_only_after_verified_and_debited",
      httpStatus: 200,
      unknownTxCheckPerformed: false,
      rowWritten: true,
      debitedUnits: 1,
    };
  }
  if (input.verification === "unknown_transaction") {
    if (checks.used >= checks.limit) {
      return {
        ...tail,
        verdict: expiredRow ? "replay_expired_then_rate_limited_unknown_tx_check" : "rate_limited_unknown_tx_check",
        reason: "unknown_tx_check_rate_limited_no_row_no_node_call",
        httpStatus: 429,
        unknownTxCheckPerformed: false,
        rowWritten: false,
        debitedUnits: 0,
      };
    }
    return {
      ...tail,
      verdict: expiredRow ? "replay_expired_then_unknown_transaction_rejected" : "unknown_transaction_rejected",
      reason: "unknown_transaction_not_paid_no_row",
      httpStatus: 402,
      unknownTxCheckPerformed: true,
      rowWritten: false,
      debitedUnits: 0,
    };
  }
  return {
    ...tail,
    verdict: expiredRow ? "replay_expired_then_invalid_payment_rejected" : "invalid_payment_rejected",
    reason: "payment_not_verified_no_row",
    httpStatus: 402,
    unknownTxCheckPerformed: false,
    rowWritten: false,
    debitedUnits: 0,
  };
}

/**
 * evaluateReplayKey -- grade one caller or seller record (dispatched on side).
 */
export function evaluateReplayKey(input = {}) {
  const base = baseResult();
  if (!isObject(input)) {
    return { ...base, verdict: "input_invalid", reason: "input_malformed", issues: ["INPUT_NOT_OBJECT"], keyState: "none" };
  }
  if (input.side === "caller") return evaluateCaller(input, base);
  if (input.side === "seller") return evaluateSeller(input, base);
  return { ...base, verdict: "input_invalid", reason: "side_invalid", issues: ["SIDE_INVALID"], keyState: "none" };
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
  const callers = results.filter((r) => r.side === "caller");
  const sellers = results.filter((r) => r.side === "seller");
  return {
    rows: results.length,
    callerRows: callers.length,
    sellerRows: sellers.length,
    rowsByVerdict: countBy(results.map((r) => r.verdict)),
    callerRowsByKeyState: countBy(callers.map((r) => r.keyState)),
    callerPreAuthorizationRefusals: callers.filter((r) => r.refusalClass === "pre_authorization").length,
    callerPostAuthorizationRefusals: callers.filter((r) => r.refusalClass === "post_authorization").length,
    callerReplayStates: callers.filter((r) => r.retryOutcome === "replay_existing_state").length,
    callerFreshAttemptsAllowed: callers.filter((r) => r.retryOutcome === "fresh_attempt_allowed" || r.retryOutcome === "fresh_key_can_start_new_payment").length,
    callerBlockedUnresolved: callers.filter((r) => r.retryOutcome === "blocked_unresolved_payment").length,
    sellerConflicts409: sellers.filter((r) => r.httpStatus === 409).length,
    sellerReplayHits: sellers.filter((r) => r.replay === true).length,
    sellerDefectRows: sellers.filter((r) => r.verdict === "id_only_cache_serves_cached_body_for_different_request").length,
    sellerRowsWritten: sellers.filter((r) => r.rowWritten === true).length,
    sellerRateLimited: sellers.filter((r) => r.httpStatus === 429).length,
    sellerStoredBodiesServed: sellers.filter((r) => r.storedResponseServed !== null).length,
    automaticChecksObserved: 0,
    requestKeySentToSeller: false,
    replayPathRecoversSigner: false,
    textIgnoredRows: results.filter((r) => r.textIgnored === true).length,
  };
}

export function runPacket(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateReplayKey(vector.input);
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
    process.stderr.write("usage: replay-key.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("replay-key: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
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
