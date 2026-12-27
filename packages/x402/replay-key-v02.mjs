#!/usr/bin/env node
/**
 * replay-key-v02.mjs -- CG-X402-REPLAY-KEY/2, packet cut v0.2.
 *
 * Additive packet for the two questions left open in x402 issue #4198 after
 * v0.1 (spec/x402-replay-key-v0.1.json stays frozen):
 *
 * 1. Selliksss's exact #4930 requestFingerprint at e858720:
 *      sha256(JSON.stringify([scheme, network, asset.toLowerCase(), amount,
 *        payTo.toLowerCase(), method.toUpperCase(), path]))
 *    It binds terms + route, not payer and not signed bytes. v0.2 prints the
 *    exact preimage string and grades four identity modes over one prior row:
 *      signed_bytes            sha256(sig) + ":" + sha256(body)
 *      terms_route             the #4930 list, alone
 *      terms_route_payer       the #4930 list plus payer
 *      terms_route_payer_body  terms + route + payer, plus body sha256
 *    Each single fingerprint has a named blind spot, shown as its own row:
 *    signed bytes alone refuses a legitimate re-sign and replays changed terms;
 *    terms_route alone serves the first body to a second wallet; terms+payer
 *    without body serves a response across different request bodies.
 *    Payer must be the verified payer; an asserted header is ignored and fails
 *    closed.
 *
 * 2. bytecoinBCN-community's exact bcn-pay audit event names (refused, pending,
 *    sent, failed, reconciled) as an offline audit-log reader. Only documented
 *    event names and field names are modelled. No real held sequence was
 *    supplied and none is invented. Hash-chain fields prev and h must be
 *    present and are carried, not recomputed (the chain formula was not
 *    supplied). A no-op check writes no event, so poll count is not recoverable
 *    from the log.
 *
 * What this is NOT: a SQLite database, wallet, HTTP server, replay cache,
 * node or chain client, ledger or safety proof. Evidence is caller-supplied.
 * It makes no network call and stores nothing. VERIFIED != SAFE; PASS != SAFE.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-REPLAY-KEY/2";
export const PACKET_ID = "x402-replay-key-v0.2";
export const IDENTITY_MODES = Object.freeze([
  "signed_bytes",
  "terms_route",
  "terms_route_payer",
  "terms_route_payer_body",
]);
export const VERIFICATIONS = Object.freeze(["verified", "unknown_transaction", "invalid"]);
export const RETRY_KEYS = Object.freeze(["same", "fresh"]);
export const AUDIT_PATH_EVENTS = Object.freeze(["refused", "pending", "sent", "failed", "reconciled"]);
export const SELLER_SCOPE = Object.freeze({
  identityKeyIncludesRoute: true,
  signedBytesQuestion: "who_may_collect_it",
  termsRouteQuestion: "same_purchase",
  payerQuestion: "second_wallet_same_terms",
  payerMustBeVerified: true,
  payerHeaderIgnored: true,
  termsRouteExactList: "scheme,network,asset.toLowerCase(),amount,payTo.toLowerCase(),method.toUpperCase(),path",
});
export const AUDIT_SCOPE = Object.freeze({
  source: "documented_event_names_from_issue_4198_bytecoin_comment",
  eventsOnPath: "refused,pending,sent,failed,reconciled",
  refusedRowStoredWithoutCallerKey: true,
  noopCheckWritesNoEvent: true,
  pollCountRecoverableFromLog: false,
  hashChainFieldsPresent: true,
  hashChainVerified: false,
  realHeldSequenceAvailable: false,
  pendingKeyPolicy: "conservative_hold",
  postAuthorizationRefusalInBcnPay: false,
  payerInBcnRecords: false,
});
export const BOUNDARY =
  "Offline grader over caller-supplied seller requests/prior rows and caller-supplied audit-log lines. No SQLite database, wallet, HTTP server, replay cache, node or chain lookup, payment or debit. The terms-and-route preimage is printed so it can be compared byte for byte. Payer must be the verified payer; an asserted header is ignored. The bcn-pay path uses documented event names only: no real held sequence was supplied, and the audit hash chain is not recomputed. VERIFIED != SAFE; PASS != SAFE.";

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

function isAmountValue(v) {
  return (nonEmpty(v) && /^[0-9]+$/.test(v)) || isNonNegInt(v);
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

export function normalizePayer(payer) {
  return /^0x[0-9a-fA-F]{40}$/.test(payer) ? payer.toLowerCase() : payer;
}

export function termsRouteFields(terms, method, path) {
  return [
    terms.scheme,
    terms.network,
    terms.asset.toLowerCase(),
    terms.amount,
    terms.payTo.toLowerCase(),
    method.toUpperCase(),
    path,
  ];
}

export function normalizeTermsRoute(terms, method, path) {
  return JSON.stringify(termsRouteFields(terms, method, path));
}

export function normalizeTermsRouteWithPayer(terms, method, path, payer) {
  const fields = termsRouteFields(terms, method, path);
  fields.push(normalizePayer(payer));
  return JSON.stringify(fields);
}

function fingerprintInputs(request) {
  const termsRoutePreimage = normalizeTermsRoute(request.terms, request.method, request.path);
  const termsRouteFingerprint = sha256Hex(termsRoutePreimage);
  const hasPayer = nonEmpty(request.verifiedPayer);
  const termsRoutePayerPreimage = hasPayer
    ? normalizeTermsRouteWithPayer(request.terms, request.method, request.path, request.verifiedPayer)
    : null;
  const termsRoutePayerFingerprint = hasPayer ? sha256Hex(termsRoutePayerPreimage) : null;
  const bodySha256 = sha256Hex(request.body);
  return {
    termsRoutePreimage,
    termsRouteFingerprint,
    termsRoutePayerPreimage,
    termsRoutePayerFingerprint,
    payerNormalized: hasPayer ? normalizePayer(request.verifiedPayer) : null,
    signedBytesFingerprint: sha256Hex(request.signatureBytes) + ":" + bodySha256,
    bodySha256,
  };
}

function selectedFingerprint(mode, fp) {
  if (mode === "signed_bytes") return fp.signedBytesFingerprint;
  if (mode === "terms_route") return fp.termsRouteFingerprint;
  if (mode === "terms_route_payer") return fp.termsRoutePayerFingerprint;
  return fp.termsRoutePayerFingerprint + ":" + fp.bodySha256;
}

function baseResult() {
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
  };
}

function validateTerms(terms, prefix, issues) {
  if (!isObject(terms)) {
    issues.push(`${prefix}_TERMS_NOT_OBJECT`);
    return;
  }
  for (const field of ["scheme", "network", "asset", "payTo"]) {
    if (!nonEmpty(terms[field])) issues.push(`${prefix}_TERM_${field.toUpperCase()}_INVALID`);
  }
  if (!isAmountValue(terms.amount)) issues.push(`${prefix}_TERM_AMOUNT_INVALID`);
}

function validatePayerField(obj, prefix, issues) {
  if (hasOwn(obj, "verifiedPayer") && obj.verifiedPayer !== null && obj.verifiedPayer !== undefined && !nonEmpty(obj.verifiedPayer)) {
    issues.push(`${prefix}_VERIFIED_PAYER_INVALID`);
  }
  if (hasOwn(obj, "assertedPayerHeader") && obj.assertedPayerHeader !== null && obj.assertedPayerHeader !== undefined && !nonEmpty(obj.assertedPayerHeader)) {
    issues.push(`${prefix}_ASSERTED_PAYER_HEADER_INVALID`);
  }
}

function evaluateSeller(input, base) {
  const issues = [];
  const mode = input.identityMode;
  if (!IDENTITY_MODES.includes(mode)) issues.push("IDENTITY_MODE_INVALID");
  const request = isObject(input.request) ? input.request : null;
  if (!request) {
    issues.push("REQUEST_NOT_OBJECT");
  } else {
    for (const field of ["id", "method", "path", "signatureBytes"]) {
      if (!nonEmpty(request[field])) issues.push(`REQUEST_${field.toUpperCase()}_INVALID`);
    }
    if (typeof request.body !== "string") issues.push("REQUEST_BODY_INVALID");
    validateTerms(request.terms, "REQUEST", issues);
    validatePayerField(request, "REQUEST", issues);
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
      validateTerms(prior.terms, "PRIOR", issues);
      validatePayerField(prior, "PRIOR", issues);
      const sr = prior.storedResponse;
      if (!isObject(sr) || !Number.isInteger(sr.status) || sr.status < 100 || sr.status > 599 || typeof sr.body !== "string") {
        issues.push("PRIOR_STORED_RESPONSE_INVALID");
      }
      if (!isNonNegInt(prior.debitedUnits) || prior.debitedUnits < 1) issues.push("PRIOR_DEBITED_UNITS_INVALID");
      if (!isNonNegInt(prior.ageSeconds)) issues.push("PRIOR_AGE_SECONDS_INVALID");
    }
  }
  const payerMode = mode === "terms_route_payer" || mode === "terms_route_payer_body";
  if (payerMode && request) {
    if (!nonEmpty(request.verifiedPayer)) {
      issues.push("PAYER_NOT_VERIFIED");
      if (nonEmpty(request.assertedPayerHeader)) issues.push("PAYER_HEADER_IGNORED");
    }
  }
  if (payerMode && prior && isObject(prior) && !nonEmpty(prior.verifiedPayer)) {
    issues.push("PRIOR_PAYER_NOT_VERIFIED");
  }
  if (issues.length > 0) {
    return {
      ...base,
      side: "seller",
      verdict: "input_invalid",
      reason: "input_malformed",
      issues,
      identityMode: IDENTITY_MODES.includes(mode) ? mode : null,
      httpStatus: null,
      payerSource: request && nonEmpty(request.verifiedPayer) ? "verified_payload" : request && nonEmpty(request.assertedPayerHeader) ? "asserted_header_rejected" : null,
    };
  }

  const reqFp = fingerprintInputs(request);
  const priorFp = prior ? fingerprintInputs(prior) : null;
  const ttl = policy.replayTtlSeconds;
  const priorMatchesId = prior !== null && prior.id === request.id;
  const expired = priorMatchesId ? prior.ageSeconds >= ttl : false;
  const remaining = priorMatchesId ? Math.max(0, ttl - prior.ageSeconds) : null;
  const activePrior = priorMatchesId && !expired;
  const reqPayerSource = nonEmpty(request.verifiedPayer) ? "verified_payload" : null;
  const out = {
    ...base,
    side: "seller",
    issues: [],
    cacheMode: "identity_bound",
    identityMode: mode,
    replayWindowSeconds: ttl,
    termsRoutePreimage: reqFp.termsRoutePreimage,
    termsRouteFingerprint: reqFp.termsRouteFingerprint,
    termsRoutePayerPreimage: reqFp.termsRoutePayerPreimage,
    termsRoutePayerFingerprint: reqFp.termsRoutePayerFingerprint,
    signedBytesFingerprint: reqFp.signedBytesFingerprint,
    bodySha256: reqFp.bodySha256,
    payerSource: reqPayerSource,
    payerNormalized: reqFp.payerNormalized,
  };

  if (activePrior) {
    const routeMatches = prior.method === request.method && prior.path === request.path;
    const stored = { status: prior.storedResponse.status, body: prior.storedResponse.body };
    if (!routeMatches) {
      return {
        ...out,
        verdict: "conflict_409_request_binding_mismatch",
        reason: "same_id_different_method_or_path",
        httpStatus: 409,
        conflict: true,
        replay: false,
        storedResponseServed: null,
        routeMatches: false,
        requestBindingChecked: true,
        identityChecked: false,
        fingerprintChecked: false,
        identityMatches: null,
        remainingTtlSeconds: remaining,
        verificationRequired: false,
        unknownTxCheckPerformed: false,
        rowWritten: false,
        debitedUnits: 0,
      };
    }
    const reqSelected = selectedFingerprint(mode, reqFp);
    const priorSelected = selectedFingerprint(mode, priorFp);
    const identityMatches = reqSelected === priorSelected;
    const sameTermsRoute = reqFp.termsRouteFingerprint === priorFp.termsRouteFingerprint;
    const samePayer = reqFp.payerNormalized !== null && priorFp.payerNormalized !== null ? reqFp.payerNormalized === priorFp.payerNormalized : null;
    const sameBody = reqFp.bodySha256 === priorFp.bodySha256;
    const sameSignatureBytes = reqFp.signedBytesFingerprint === priorFp.signedBytesFingerprint;
    const reSignSamePayer = sameTermsRoute && samePayer === true && sameBody && !sameSignatureBytes;
    const secondWalletSameTerms = sameTermsRoute && samePayer === false;
    const differentBodySameTermsPayer = sameTermsRoute && samePayer === true && !sameBody;
    const common = {
      ...out,
      routeMatches: true,
      requestBindingChecked: true,
      identityChecked: true,
      fingerprintChecked: true,
      identityMatches,
      sameTermsRoute,
      samePayer,
      sameBody,
      sameSignatureBytes,
      reSignSamePayer,
      secondWalletSameTerms,
      differentBodySameTermsPayer,
      remainingTtlSeconds: remaining,
      replayExpired: false,
      verificationRequired: false,
      unknownTxCheckPerformed: false,
      rowWritten: false,
      debitedUnits: 0,
    };
    if (identityMatches) {
      return {
        ...common,
        verdict: "replay_hit_identity_matched",
        reason: "stored_response_replayed_under_selected_identity",
        httpStatus: stored.status,
        conflict: false,
        replay: true,
        storedResponseServed: stored,
        legitimateRetryRefused: false,
        secondWalletServedFirstBody: secondWalletSameTerms,
        storedBodyServedForDifferentBody: !sameBody,
        differentTermsReplayed: !sameTermsRoute,
      };
    }
    return {
      ...common,
      verdict: "conflict_409_identity_mismatch",
      reason: "same_id_and_route_but_selected_identity_differs",
      httpStatus: 409,
      conflict: true,
      replay: false,
      storedResponseServed: null,
      legitimateRetryRefused: reSignSamePayer,
      secondWalletServedFirstBody: false,
      storedBodyServedForDifferentBody: false,
      differentTermsReplayed: false,
    };
  }

  const tail = {
    ...out,
    routeMatches: null,
    requestBindingChecked: false,
    identityChecked: false,
    fingerprintChecked: false,
    identityMatches: null,
    replay: false,
    conflict: false,
    storedResponseServed: null,
    replayExpired: expired,
    remainingTtlSeconds: expired ? 0 : null,
    verificationRequired: true,
    legitimateRetryRefused: false,
    secondWalletServedFirstBody: false,
    storedBodyServedForDifferentBody: false,
    differentTermsReplayed: false,
  };
  if (input.verification === "verified") {
    return {
      ...tail,
      verdict: expired ? "replay_expired_then_verified_store_row_after_debit" : "first_use_verified_store_row_after_debit",
      reason: expired ? "ttl_elapsed_row_not_served_new_verification_and_debit" : "row_written_only_after_verified_and_debited",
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
        verdict: expired ? "replay_expired_then_rate_limited_unknown_tx_check" : "rate_limited_unknown_tx_check",
        reason: "unknown_tx_check_rate_limited_no_row_no_node_call",
        httpStatus: 429,
        unknownTxCheckPerformed: false,
        rowWritten: false,
        debitedUnits: 0,
      };
    }
    return {
      ...tail,
      verdict: expired ? "replay_expired_then_unknown_transaction_rejected" : "unknown_transaction_rejected",
      reason: "unknown_transaction_not_paid_no_row",
      httpStatus: 402,
      unknownTxCheckPerformed: true,
      rowWritten: false,
      debitedUnits: 0,
    };
  }
  return {
    ...tail,
    verdict: expired ? "replay_expired_then_invalid_payment_rejected" : "invalid_payment_rejected",
    reason: "payment_not_verified_no_row",
    httpStatus: 402,
    unknownTxCheckPerformed: false,
    rowWritten: false,
    debitedUnits: 0,
  };
}

function auditMalformed(base, input, issues, eventCount) {
  return {
    ...base,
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
    pollCountRecoverableFromLog: false,
    textIgnored: true,
  };
}

function evaluateBcnAudit(input, base) {
  const issues = [];
  if (!nonEmpty(input.requestKey)) issues.push("REQUEST_KEY_INVALID");
  if (!Array.isArray(input.events)) issues.push("EVENTS_NOT_ARRAY");
  let retryKey = null;
  if (hasOwn(input, "retry") && input.retry !== undefined && input.retry !== null) {
    if (!isObject(input.retry) || !RETRY_KEYS.includes(input.retry.requestKey)) issues.push("RETRY_KEY_INVALID");
    else retryKey = input.retry.requestKey;
  }
  let noopChecks = 0;
  if (hasOwn(input, "noopChecks") && input.noopChecks !== undefined && input.noopChecks !== null) {
    if (!isNonNegInt(input.noopChecks)) issues.push("NOOP_CHECKS_INVALID");
    else noopChecks = input.noopChecks;
  }
  if (issues.length > 0) {
    return {
      ...base,
      side: "bcn_audit",
      verdict: "input_invalid",
      reason: "input_malformed",
      issues,
      requestKey: nonEmpty(input.requestKey) ? input.requestKey : null,
      keyState: "none",
    };
  }
  const events = input.events;
  const eventIssues = [];
  const timeRe = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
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
    if (!AUDIT_PATH_EVENTS.includes(ev.event)) continue; // other log events (fetches, approvals) are ignored
    const tag = `AUDIT_${i}_${ev.event.toUpperCase()}`;
    if (typeof ev.time !== "string" || !timeRe.test(ev.time)) eventIssues.push(`AUDIT_${i}_TIME_INVALID`);
    if (typeof ev.prev !== "string") eventIssues.push(`AUDIT_${i}_PREV_INVALID`);
    if (!nonEmpty(ev.h)) eventIssues.push(`AUDIT_${i}_HASH_INVALID`);
    if (!nonEmpty(ev.id)) eventIssues.push(`${tag}_ID_INVALID`);
    const needText = (field) => {
      if (!nonEmpty(ev[field])) eventIssues.push(`${tag}_${field.toUpperCase()}_INVALID`);
    };
    if (ev.event === "refused" || ev.event === "pending") {
      needText("address");
      needText("why");
      needText("reason");
      if (!isAmountValue(ev.amount)) eventIssues.push(`${tag}_AMOUNT_INVALID`);
    } else if (ev.event === "sent") {
      needText("address");
      needText("tx");
      needText("by");
      if (!isAmountValue(ev.amount)) eventIssues.push(`${tag}_AMOUNT_INVALID`);
      if (!isAmountValue(ev.fee)) eventIssues.push(`${tag}_FEE_INVALID`);
    } else if (ev.event === "failed") {
      needText("why");
      if (!hasOwn(ev, "unknown") || typeof ev.unknown !== "boolean") eventIssues.push(`${tag}_UNKNOWN_INVALID`);
      if (!hasOwn(ev, "tx") || !(ev.tx === null || nonEmpty(ev.tx))) eventIssues.push(`${tag}_TX_INVALID`);
    } else if (ev.event === "reconciled") {
      needText("why");
      if (!["sent", "failed"].includes(ev.status)) eventIssues.push(`${tag}_STATUS_INVALID`);
      if (!hasOwn(ev, "tx") || !(ev.tx === null || nonEmpty(ev.tx))) eventIssues.push(`${tag}_TX_INVALID`);
    }
  }
  if (eventIssues.length > 0) return auditMalformed(base, input, eventIssues, events.length);

  const st = {
    keyState: "free",
    refusalClass: "none",
    authorizationExists: null,
    paymentsCreated: 0,
    amountCounted: false,
    reconcileRequired: false,
    transactionHash: null,
    reason: "key_free_no_payment",
    ignoredEvents: 0,
    pathEventCount: 0,
    chainFieldsPresent: true,
  };
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!AUDIT_PATH_EVENTS.includes(ev.event)) {
      st.ignoredEvents += 1;
      continue;
    }
    st.pathEventCount += 1;
    if (typeof ev.prev !== "string" || !nonEmpty(ev.h)) st.chainFieldsPresent = false;
    if (ev.event === "refused") {
      if (st.keyState !== "free") return auditMalformed(base, input, [`AUDIT_${i}_REFUSED_AFTER_KEY_HELD`], events.length);
      st.refusalClass = "pre_authorization";
      st.authorizationExists = false;
      st.paymentsCreated = 0;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.reason = "pre_authorization_refusal_row_stored_without_caller_key";
    } else if (ev.event === "pending") {
      if (st.keyState !== "free") return auditMalformed(base, input, [`AUDIT_${i}_PENDING_ON_NON_FREE_KEY`], events.length);
      st.keyState = "pending_owner";
      st.authorizationExists = null;
      st.paymentsCreated = 1;
      st.amountCounted = false;
      st.reconcileRequired = false;
      st.reason = "pending_awaits_owner_conservative_key_hold";
    } else if (ev.event === "sent") {
      if (!["free", "pending_owner"].includes(st.keyState)) {
        return auditMalformed(base, input, [`AUDIT_${i}_SENT_WITHOUT_PENDING_OR_FREE_KEY`], events.length);
      }
      st.keyState = "sent_unsettled";
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.amountCounted = true;
      st.reconcileRequired = true;
      st.transactionHash = ev.tx;
      st.reason = "sent_broadcast_unsettled_counted";
    } else if (ev.event === "failed") {
      if (!["free", "pending_owner", "sent_unsettled"].includes(st.keyState)) {
        return auditMalformed(base, input, [`AUDIT_${i}_FAILED_ON_INVALID_KEY_STATE`], events.length);
      }
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      if (ev.unknown === true) {
        st.keyState = "sending";
        st.amountCounted = true;
        st.reconcileRequired = true;
        st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
        st.reason = "failed_unknown_true_stays_sending_counted";
      } else {
        st.keyState = "failed_bound";
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
        st.reason = "failed_unknown_false_key_stays_bound";
      }
    } else if (ev.event === "reconciled") {
      if (!["sending", "sent_unsettled"].includes(st.keyState)) {
        return auditMalformed(base, input, [`AUDIT_${i}_RECONCILED_WITHOUT_SENDING_RECORD`], events.length);
      }
      st.authorizationExists = true;
      st.paymentsCreated = 1;
      st.transactionHash = hasOwn(ev, "tx") ? ev.tx : null;
      if (ev.status === "sent") {
        st.keyState = "settled";
        st.amountCounted = true;
        st.reconcileRequired = false;
        st.reason = "reconciled_sent_settled";
      } else {
        st.keyState = "released_failed";
        st.amountCounted = false;
        st.reconcileRequired = false;
        st.reason = "reconciled_failed_released_key_stays_bound";
      }
    }
  }

  const keyReusable = st.keyState === "free";
  const freshMayStart = ["free", "failed_bound", "released_failed", "settled"].includes(st.keyState);
  let newPaymentRule = "blocked_while_unresolved";
  if (keyReusable) newPaymentRule = "same_key_allowed";
  else if (freshMayStart) newPaymentRule = "fresh_key_required";
  let retryOutcome = null;
  if (retryKey !== null) {
    if (st.keyState === "free") retryOutcome = "fresh_attempt_allowed";
    else if (freshMayStart) retryOutcome = retryKey === "same" ? "replay_existing_state" : "fresh_key_can_start_new_payment";
    else if (["pending_owner", "sending", "sent_unsettled"].includes(st.keyState)) {
      retryOutcome = retryKey === "same" ? "replay_existing_state" : "blocked_unresolved_payment";
    }
  }
  return {
    ...base,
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
    newPaymentAllowed: retryOutcome === "fresh_attempt_allowed" || retryOutcome === "fresh_key_can_start_new_payment",
    freshKeyMayStartNewPayment: freshMayStart,
    noopChecksProvided: noopChecks,
    noopChecksVisibleInLog: 0,
    pollCountRecoverableFromLog: false,
    auditHashChainFieldsPresent: st.chainFieldsPresent,
    auditHashChainVerified: false,
    realHeldSequence: false,
  };
}

export function evaluateReplayKeyV02(input = {}) {
  const base = baseResult();
  if (!isObject(input)) {
    return { ...base, verdict: "input_invalid", reason: "input_malformed", issues: ["INPUT_NOT_OBJECT"], keyState: "none" };
  }
  if (input.side === "seller") return evaluateSeller(input, base);
  if (input.side === "bcn_audit") return evaluateBcnAudit(input, base);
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
  const sellers = results.filter((r) => r.side === "seller");
  const audits = results.filter((r) => r.side === "bcn_audit");
  const defectRows = sellers.filter((r) => r.secondWalletServedFirstBody || r.storedBodyServedForDifferentBody || r.differentTermsReplayed).length;
  return {
    rows: results.length,
    sellerRows: sellers.length,
    bcnRows: audits.length,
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
    bcnRealHeldSequences: audits.filter((r) => r.realHeldSequence === true).length,
    bcnHashChainVerified: audits.filter((r) => r.auditHashChainVerified === true).length,
    bcnPollCountRecoverable: audits.filter((r) => r.pollCountRecoverableFromLog === true).length,
    automaticChecksObserved: 0,
    textIgnoredRows: results.filter((r) => r.textIgnored === true).length,
  };
}

export function runPacketV02(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateReplayKeyV02(vector.input);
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
    process.stderr.write("usage: replay-key-v02.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("replay-key-v02: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  const report = runPacketV02(packet);
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.failed === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
