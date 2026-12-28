#!/usr/bin/env node
/**
 * auth-state-v02.mjs — CG-X402-AUTH-STATE/1, packet cut v0.2.
 *
 * Grades the seller-side answer around authorization cancellation, unreadable
 * events, already-paid state and named recovery settlement. The rules come
 * from the January rows named in x402 issue #4293 comment 8120177403:
 *
 *   - Event decides, bit does not. `authorizationState: true` after
 *     AuthorizationUsed and after AuthorizationCanceled is one bit carrying
 *     two facts; it is never payment evidence and never reason to pay again.
 *   - AuthorizationCanceled inside 60 seconds of chain time is
 *     observation_pending_hold: 409 with a short Retry-After, the network and
 *     transaction named for a cold check, and canStillBePaid false. At 60
 *     seconds of chain time (inclusive) not-paid is earned: 402 fresh attempt.
 *   - A readable read with no events does not earn 402 or freshAttemptAllowed
 *     on elapsed time alone. It stays a hold unless coverage with a read
 *     position is present (coverage.sinceChainTime plus coverage.readPosition,
 *     or evidenceSinceChainTime plus a top-level readPosition). Readable
 *     absence without proven coverage holds at 409 while fresh and 503 once
 *     stuck, at any elapsed chain time.
 *   - Unreadable event never answers 200. It holds at 409 while fresh, then
 *     503 payment unresolved once stuck.
 *   - alreadyPaid is server state; recovery.settlement is named beside the
 *     result when present. A conflict between them holds at 503.
 *   - Identity consumption prints per rail: on Hedera a transaction ID that
 *     reached consensus is spent permanently with fees charged even when
 *     nothing moved, so there is no cancel-frees-it row; an EVM authorization
 *     nonce is named as authorization_nonce instead.
 *
 * Offline, deterministic, caller-supplied evidence only. No network, no
 * RPC, no mirror-node call, no wallet, no settlement, no wall clock.
 * VERIFIED != SAFE; PASS != SAFE.
 *
 * Usage:
 *   node packages/x402/auth-state-v02.mjs --packet spec/x402-auth-state-v0.2.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-AUTH-STATE/1";
export const PACKET_ID = "x402-auth-state-v0.2";
export const BOUNDARY =
  "Caller-supplied chain events, server state, coverage proof, read position and recovery settlement only. No network, no wallet, no signer, no RPC, no mirror-node call, no settlement and no wall clock. Chain time is the caller-supplied chain timestamp. A result message is never evidence. The authorization bit is never payment evidence. Bare readable absence is never earned not-paid without proven coverage. VERIFIED != SAFE; PASS != SAFE.";

export const OBSERVATION_WINDOW_SECONDS = 60;
export const RETRY_AFTER_SECONDS = 2;
export const BOUNDARY_TEXT =
  "elapsed < 60 -> 409 hold; elapsed >= 60 -> 402 not-paid earned for a readable AuthorizationCanceled event past the window, or for readable absence only when coverage with a read position is proven; bare readable absence holds 409 then 503; unreadable or unresolved holds 409 then 503";
export const TRUST_SCOPE = Object.freeze({
  releaseAuthority: "caller_supplied_events_and_server_state",
  chainCheck: false,
  secondNodeCheck: false,
  wallClockUsed: false,
  clock: "chain_time_from_caller_supplied_events",
  authorizationBitIsPaymentEvidence: false,
  eventDecides: true,
  hederaTxIdAtConsensusSpentPermanently: true,
  feesChargedOnConsensusEvenIfNothingMoved: true,
  canStillBePaidIsNeverEmitted: true,
  coverageRequiredForReadableAbsence: true,
  bareReadableAbsenceNeverEarns402: true,
  coverageSource: "caller_supplied_coverage_and_read_position",
});

const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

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
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return null;
  const d = new Date(text);
  if (
    d.getUTCFullYear() !== Number(m[1]) ||
    d.getUTCMonth() + 1 !== Number(m[2]) ||
    d.getUTCDate() !== Number(m[3]) ||
    d.getUTCHours() !== Number(m[4]) ||
    d.getUTCMinutes() !== Number(m[5]) ||
    d.getUTCSeconds() !== Number(m[6])
  ) {
    return null;
  }
  return Math.floor(ms / 1000);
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

export function identityConsumptionFor(rail) {
  if (rail === "hedera") {
    return {
      rail: "hedera",
      rule: "consensus_txid",
      cancelFreesIdentity: false,
      feesChargedOnConsensus: true,
      note: "A Hedera transaction ID that reached consensus is spent permanently with fees charged even when nothing moved; no cancel-frees-it row exists on this rail.",
    };
  }
  if (rail === "evm") {
    return {
      rail: "evm",
      rule: "authorization_nonce",
      cancelFreesIdentity: true,
      feesChargedOnConsensus: false,
      note: "An EVM authorization nonce is separate from settlement; cancellation is a chain event, not a bit, and the 60-second chain-time hold still applies before a fresh attempt.",
    };
  }
  return {
    rail: typeof rail === "string" ? rail : null,
    rule: "unknown_rail",
    cancelFreesIdentity: null,
    feesChargedOnConsensus: null,
    note: "Rail not recognized; identity consumption is not assumed from the word authorization.",
  };
}

function emptyResult(caseId) {
  return {
    caseId,
    verdict: "invalid_evidence",
    action: "reject_input",
    statusCode: null,
    headers: {},
    state: "invalid",
    reason: "invalid_evidence",
    eventReadable: null,
    eventSeen: null,
    authorizationState: {
      present: false,
      value: null,
      reading: "not_supplied",
      isPaymentEvidence: false,
    },
    bitContradictedByEvent: false,
    chainTimeBasis: "caller_supplied_chain_time",
    decisionChainTime: null,
    elapsedChainSeconds: null,
    observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
    coverageProven: false,
    coverageSinceChainTime: null,
    readPosition: null,
    notPaidBasis: null,
    boundary: BOUNDARY_TEXT,
    retryAfterSeconds: null,
    freshAttemptAllowed: false,
    oldAuthorizationCanStillBePaid: false,
    newAuthorizationRequired: false,
    alreadyPaid: { present: false, value: null, source: "caller_supplied_server_state" },
    recoverySettlement: {
      present: false,
      value: null,
      source: "caller_supplied_server_state",
      namedBesideResult: true,
    },
    canStillBePaid: false,
    coldCheck: { network: null, transactionId: null, required: false },
    identityConsumption: identityConsumptionFor(null),
    trustScope: { ...TRUST_SCOPE },
    conflicts: [],
  };
}

function finalizeHold(out, { elapsed, retryable, statePrefix }) {
  out.elapsedChainSeconds = elapsed;
  if (retryable) {
    out.verdict = statePrefix;
    out.action = "hold_409_retry_same_check";
    out.statusCode = 409;
    out.headers = { "Retry-After": String(RETRY_AFTER_SECONDS) };
    out.state = statePrefix;
    out.retryAfterSeconds = RETRY_AFTER_SECONDS;
  } else {
    out.verdict = statePrefix;
    out.action = "hold_503_manual_reconcile";
    out.statusCode = 503;
    out.headers = {};
    out.state = `${statePrefix}_stuck`;
    out.retryAfterSeconds = null;
  }
  out.freshAttemptAllowed = false;
  out.newAuthorizationRequired = false;
  out.oldAuthorizationCanStillBePaid = false;
  out.canStillBePaid = false;
}

function finalizePaid(out, reason) {
  out.verdict = "paid";
  out.action = "deliver_answer_no_new_signing";
  out.statusCode = 200;
  out.headers = {};
  out.state = "paid";
  out.reason = reason;
  out.retryAfterSeconds = null;
  out.freshAttemptAllowed = false;
  out.newAuthorizationRequired = false;
  out.oldAuthorizationCanStillBePaid = false;
  out.canStillBePaid = false;
}

function readPositionError(rp, decision, since) {
  if (!isObject(rp)) return "invalid_read_position";
  if (!nonEmpty(rp.node)) return "invalid_read_position";
  const at = parseIsoSeconds(rp.at);
  if (at === null || at > decision) return "invalid_read_position";
  if (since !== null && at < since) return "invalid_read_position";
  return null;
}

function finalizeNotPaidEarned(out, elapsed, reason) {
  out.elapsedChainSeconds = elapsed;
  out.verdict = "not_paid_earned";
  out.action = "fresh_402_allowed";
  out.statusCode = 402;
  out.headers = {};
  out.state = "not_paid_earned";
  out.reason = reason;
  out.retryAfterSeconds = null;
  out.freshAttemptAllowed = true;
  out.newAuthorizationRequired = true;
  out.oldAuthorizationCanStillBePaid = false;
  out.canStillBePaid = false;
}

export function evaluateAuthState(input, caseId = null) {
  const out = emptyResult(caseId);
  if (!isObject(input)) return out;

  const attempt = input.attempt;
  const railOk =
    isObject(attempt) &&
    nonEmpty(attempt.purchaseId) &&
    nonEmpty(attempt.network) &&
    (attempt.rail === "evm" || attempt.rail === "hedera");
  const decision = parseIsoSeconds(input.decisionChainTime);
  if (!railOk || decision === null) return out;

  out.decisionChainTime = input.decisionChainTime;
  out.coldCheck = {
    network: attempt.network,
    transactionId: typeof attempt.transactionId === "string" ? attempt.transactionId : null,
    required: false,
  };
  out.identityConsumption = identityConsumptionFor(attempt.rail);

  const statePresent = Object.prototype.hasOwnProperty.call(input, "authorizationState");
  let stateValue = null;
  if (statePresent) {
    if (input.authorizationState !== null && typeof input.authorizationState !== "boolean") {
      out.reason = "invalid_authorization_state";
      return out;
    }
    stateValue = input.authorizationState;
  }
  out.authorizationState.present = statePresent;
  out.authorizationState.value = stateValue;
  out.authorizationState.reading = statePresent ? (stateValue === null ? "null" : "bit_only") : "not_supplied";

  let alreadyPaid = false;
  const alreadyPresent = Object.prototype.hasOwnProperty.call(input, "alreadyPaid");
  if (alreadyPresent) {
    if (typeof input.alreadyPaid !== "boolean") {
      out.reason = "invalid_already_paid";
      return out;
    }
    alreadyPaid = input.alreadyPaid;
    out.alreadyPaid = { present: true, value: alreadyPaid, source: "caller_supplied_server_state" };
  }

  let recoveryValue = null;
  let recoveryPresent = false;
  if (Object.prototype.hasOwnProperty.call(input, "recoverySettlement")) {
    if (!nonEmpty(input.recoverySettlement)) {
      out.reason = "invalid_recovery_settlement";
      return out;
    }
    recoveryPresent = true;
    recoveryValue = input.recoverySettlement;
  } else if (isObject(input.recovery)) {
    if (!nonEmpty(input.recovery.settlement)) {
      out.reason = "invalid_recovery_settlement";
      return out;
    }
    recoveryPresent = true;
    recoveryValue = input.recovery.settlement;
  }
  if (recoveryPresent) {
    out.recoverySettlement = {
      present: true,
      value: recoveryValue,
      source: "caller_supplied_server_state",
      namedBesideResult: true,
    };
  }

  const allowedRecovery = ["settled", "landed_failed", "pending", "unresolved", "not_found"];
  if (recoveryPresent && !allowedRecovery.includes(recoveryValue)) {
    out.reason = "unknown_recovery_settlement";
    return out;
  }

  // alreadyPaid and named recovery settlement must not disagree.
  if (alreadyPaid && recoveryPresent && recoveryValue !== "settled") {
    out.conflicts = ["already_paid_vs_recovery_not_settled"];
    out.verdict = "event_conflict_hold";
    out.action = "hold_503_manual_reconcile";
    out.statusCode = 503;
    out.state = "conflict_hold";
    out.reason = "already_paid_vs_recovery_not_settled";
    out.canStillBePaid = false;
    return out;
  }

  // Event read state. An unreadable read never answers 200.
  const eventRead = input.eventRead === undefined ? "omitted" : input.eventRead;
  if (!["readable", "unreadable", "omitted"].includes(eventRead)) {
    out.reason = "invalid_event_read";
    return out;
  }
  out.eventReadable = eventRead === "readable";

  if (
    Object.prototype.hasOwnProperty.call(input, "evidenceSinceChainTime") &&
    parseIsoSeconds(input.evidenceSinceChainTime) === null
  ) {
    out.reason = "invalid_evidence_since_chain_time";
    return out;
  }
  const evidenceSince = parseIsoSeconds(input.evidenceSinceChainTime);
  const elapsedFrom = (iso) => Math.floor(decision - parseIsoSeconds(iso));

  let coverageProven = false;
  let coverageSince = null;
  let coverageSinceText = null;
  let readPosition = null;
  if (Object.prototype.hasOwnProperty.call(input, "coverage")) {
    if (!isObject(input.coverage)) {
      out.reason = "invalid_coverage";
      return out;
    }
    const cSince = parseIsoSeconds(input.coverage.sinceChainTime);
    if (cSince === null || cSince > decision) {
      out.reason = "invalid_coverage";
      return out;
    }
    const rpErr = readPositionError(input.coverage.readPosition, decision, cSince);
    if (rpErr) {
      out.reason = rpErr;
      return out;
    }
    coverageProven = true;
    coverageSince = cSince;
    coverageSinceText = input.coverage.sinceChainTime;
    readPosition = { node: input.coverage.readPosition.node, at: input.coverage.readPosition.at };
  } else if (Object.prototype.hasOwnProperty.call(input, "readPosition")) {
    if (!isObject(input.readPosition) || !nonEmpty(input.readPosition.node)) {
      out.reason = "invalid_read_position";
      return out;
    }
    const at = parseIsoSeconds(input.readPosition.at);
    if (at === null || at > decision) {
      out.reason = "invalid_read_position";
      return out;
    }
    if (evidenceSince !== null) {
      if (evidenceSince > decision || at < evidenceSince) {
        out.reason = "invalid_read_position";
        return out;
      }
      coverageProven = true;
      coverageSince = evidenceSince;
      coverageSinceText = input.evidenceSinceChainTime;
    }
    readPosition = { node: input.readPosition.node, at: input.readPosition.at };
  }
  out.coverageProven = coverageProven;
  out.coverageSinceChainTime = coverageProven ? coverageSinceText : null;
  out.readPosition = readPosition;

  let events = [];
  if (input.events !== undefined) {
    if (!Array.isArray(input.events)) {
      out.reason = "invalid_events";
      return out;
    }
    for (const ev of input.events) {
      if (!isObject(ev) || (ev.type !== "AuthorizationUsed" && ev.type !== "AuthorizationCanceled")) {
        out.reason = "invalid_event";
        return out;
      }
      const at = parseIsoSeconds(ev.chainTime);
      if (at === null || at > decision) {
        out.reason = "invalid_event_chain_time";
        return out;
      }
      events.push({ type: ev.type, chainTime: ev.chainTime, at });
    }
  }

  if (eventRead === "unreadable") {
    const baseline = evidenceSince === null ? decision : evidenceSince;
    const elapsed = Math.floor(decision - baseline);
    if (elapsed < 0) {
      out.reason = "invalid_evidence_since_chain_time";
      return out;
    }
    out.eventSeen = "unreadable";
    out.bitContradictedByEvent = false;
    out.coldCheck.required = true;
    out.reason = "event_unreadable_never_paid";
    finalizeHold(out, {
      elapsed,
      retryable: elapsed < OBSERVATION_WINDOW_SECONDS,
      statePrefix: "unreadable_hold",
    });
    if (out.statusCode === 503) out.state = "unreadable_hold_stuck";
    return out;
  }

  const hasUsed = events.some((e) => e.type === "AuthorizationUsed");
  const hasCanceled = events.some((e) => e.type === "AuthorizationCanceled");
  const usedEvent = events.find((e) => e.type === "AuthorizationUsed");
  const canceledEvent = events.find((e) => e.type === "AuthorizationCanceled");

  if (hasUsed && hasCanceled) {
    out.eventSeen = "conflict";
    out.conflicts = ["used_and_canceled_events_both_present"];
    out.verdict = "event_conflict_hold";
    out.action = "hold_503_manual_reconcile";
    out.statusCode = 503;
    out.state = "event_conflict_hold";
    out.reason = "used_and_canceled_events_both_present";
    out.canStillBePaid = false;
    return out;
  }

  if (hasUsed) {
    out.eventSeen = "AuthorizationUsed";
    out.authorizationState.reading =
      statePresent && stateValue === false ? "contradicted_by_event" : "consistent_with_event";
    out.bitContradictedByEvent = statePresent && stateValue === false;
    finalizePaid(out, "authorization_used_event_paid");
    return out;
  }

  if (hasCanceled) {
    out.eventSeen = "AuthorizationCanceled";
    out.authorizationState.reading =
      statePresent && stateValue === true ? "bit_true_but_canceled" : "consistent_with_event";
    const elapsed = Math.floor(decision - canceledEvent.at);
    out.elapsedChainSeconds = elapsed;
    if (elapsed < OBSERVATION_WINDOW_SECONDS) {
      out.coldCheck.required = true;
      out.reason = "canceled_observation_pending_hold";
      finalizeHold(out, {
        elapsed,
        retryable: true,
        statePrefix: "observation_pending_hold",
      });
      out.verdict = "observation_pending_hold";
      out.state = "observation_pending_hold";
      return out;
    }
    finalizeNotPaidEarned(out, elapsed, "canceled_not_paid_earned_after_chain_time_window");
    out.notPaidBasis = "canceled_event_past_window";
    return out;
  }

  // No readable AuthorizationUsed / AuthorizationCanceled event.
  out.eventSeen = "none";

  if (alreadyPaid) {
    out.reason = "already_paid_before_signing";
    finalizePaid(out, "already_paid_before_signing");
    return out;
  }
  if (recoveryPresent && recoveryValue === "settled") {
    out.reason = "recovery_named_settlement";
    finalizePaid(out, "recovery_named_settlement");
    return out;
  }

  const baseline =
    eventRead === "readable" && coverageProven
      ? coverageSince
      : evidenceSince === null
        ? decision
        : evidenceSince;
  const elapsed = Math.floor(decision - baseline);
  if (elapsed < 0) {
    out.reason = "invalid_evidence_since_chain_time";
    return out;
  }
  out.elapsedChainSeconds = elapsed;

  if (eventRead === "readable") {
    if (elapsed < OBSERVATION_WINDOW_SECONDS) {
      out.coldCheck.required = true;
      out.reason =
        statePresent && stateValue === true
          ? "authorization_bit_never_paid_pending"
          : "no_payment_event_pending";
      finalizeHold(out, {
        elapsed,
        retryable: true,
        statePrefix: "observation_pending_hold",
      });
      return out;
    }
    if (coverageProven) {
      finalizeNotPaidEarned(
        out,
        elapsed,
        statePresent && stateValue === true
          ? "authorization_bit_never_paid_after_window_with_coverage"
          : "no_payment_event_after_window_with_coverage",
      );
      out.notPaidBasis = "covered_readable_absence";
      return out;
    }
    out.coldCheck.required = true;
    out.reason =
      statePresent && stateValue === true
        ? "authorization_bit_never_paid_without_coverage"
        : "no_payment_event_without_coverage";
    finalizeHold(out, {
      elapsed,
      retryable: false,
      statePrefix: "observation_pending_hold",
    });
    return out;
  }

  // eventRead omitted or recovery pending/unresolved/not_found/landed_failed:
  // no 200, no fresh signing inside the branch.
  if (recoveryPresent && recoveryValue === "landed_failed") {
    out.coldCheck.required = true;
    out.reason = "recovery_named_landed_failed";
    out.elapsedChainSeconds = elapsed;
    out.verdict = "not_paid_earned";
    out.action = "fresh_402_allowed";
    out.statusCode = 402;
    out.headers = {};
    out.state = "not_paid_earned";
    out.retryAfterSeconds = null;
    out.freshAttemptAllowed = true;
    out.newAuthorizationRequired = true;
    out.oldAuthorizationCanStillBePaid = false;
    out.canStillBePaid = false;
    out.notPaidBasis = "recovery_named_landed_failed";
    return out;
  }

  out.coldCheck.required = true;
  out.reason =
    statePresent && stateValue === true
      ? "authorization_bit_never_paid"
      : recoveryPresent
        ? `recovery_named_${recoveryValue}`
        : "no_payment_event_and_no_state";
  finalizeHold(out, {
    elapsed,
    retryable: elapsed < OBSERVATION_WINDOW_SECONDS,
    statePrefix: "observation_pending_hold",
  });
  return out;
}

export function runPacket(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateAuthState(vector.input, vector.id ?? null);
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
  report.summary = authSummary(report);
  return report;
}

export function authSummary(report) {
  const byStatus = {};
  const byVerdict = {};
  let neverCanStillBePaid = true;
  let bitAsPaymentEvidence = false;
  for (const c of report.cases ?? []) {
    const r = c.result ?? {};
    if (typeof r.statusCode === "number") byStatus[String(r.statusCode)] = (byStatus[String(r.statusCode)] ?? 0) + 1;
    if (typeof r.verdict === "string") byVerdict[r.verdict] = (byVerdict[r.verdict] ?? 0) + 1;
    if (r.canStillBePaid !== false) neverCanStillBePaid = false;
    if (r.authorizationState?.isPaymentEvidence !== false) bitAsPaymentEvidence = true;
  }
  return {
    rows: report.cases?.length ?? 0,
    passed: report.passed ?? 0,
    failed: report.failed ?? 0,
    byStatus,
    byVerdict,
    neverEmitsCanStillBePaid: neverCanStillBePaid,
    authorizationBitNeverPaymentEvidence: !bitAsPaymentEvidence,
    observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
    boundary: BOUNDARY_TEXT,
  };
}

export function packetDigest(packet) {
  return sha256Hex(JSON.stringify(packet, null, 2) + "\n");
}

function main(argv) {
  const idx = argv.indexOf("--packet");
  const packetPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!packetPath) {
    process.stderr.write("usage: auth-state.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("auth-state: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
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
