#!/usr/bin/env node
/**
 * resign-evidence-v03.mjs — CG-X402-RESIGN-EVIDENCE/1, packet cut v0.3.
 *
 * A deterministic client-side rule for x402 issues #4253 and #4293: before
 * re-signing a payment whose first attempt ended in a ghost failure, dropped
 * response or timeout, classify the first attempt from money-side evidence,
 * never from a result message. `unknown` holds the reservation.
 *
 * v0.3 carries four pins added after v0.2:
 *   1. Cause split. An undeclared finality and a declared-unfinalized lookup
 *      are different holds: add the field, or fix the read. A row from before
 *      causes were printed grades unknown_cause and is never re-graded.
 *   2. Attribution. finality is a caller-supplied claim. The verdict prints as
 *      not_landed_proven_per_caller_claim and the claim carries its source
 *      beside its value; checker findings carry source "checker".
 *   3. Read position. A coverage claim with no stated read position holds,
 *      however far past validUntil it reaches.
 *   4. Key binding. Exact ids bind. Format-equivalent spellings bind only
 *      under the named, versioned canonicalization cg-x402-txkey-canon/1,
 *      with raw and canonical printed on both sides. An entry one edit away
 *      is never a match and never absence: it holds, named, and is shown only
 *      to the party who supplied the search key.
 *
 * What this is NOT: a signer, facilitator, chain client, mirror-node caller,
 * durable ledger, finality oracle or safety proof. Evidence is caller-supplied.
 * It makes no network call and stores nothing. VERIFIED != SAFE.
 *
 * Usage:
 *   node packages/x402/resign-evidence-v03.mjs --packet spec/x402-resign-evidence-v0.3.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-RESIGN-EVIDENCE/1";
export const PACKET_ID = "x402-resign-evidence-v0.3";
export const BOUNDARY =
  "Caller-supplied money-side evidence only. No network, no signer, no facilitator, no mirror-node call, no settlement and no finality claim. A result message is never evidence. finality is a caller-supplied claim, not a verifier-established fact. VERIFIED != SAFE; PASS != SAFE.";

export const CANONICALIZATION = Object.freeze({
  id: "cg-x402-txkey-canon/1",
  version: 1,
});

export const NEAR_SCOPE = Object.freeze({
  fields: ["transactionId"],
  metric: "levenshtein",
  distance: 1,
  on: "raw_not_folded",
  foldedIntoFormatEquivalence: "cg-x402-txkey-canon/1",
});

const NS_PER_SECOND = 1000000000n;
const INT_RE = /^-?\d+$/;
const POS_INT_RE = /^[1-9]\d*$/;
const TS_RE = /^(\d{1,19})(?:\.(\d{1,9}))?$/;
const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const HEDERA_ID_RE = /^(\d+\.\d+\.\d+)([@-])(\d+)([.-])(\d{1,9})$/;
const EVM_HASH_RE = /^0[xX][0-9a-fA-F]{64}$/;
const WS_EDGES_RE = /^[ \t\r\n]+|[ \t\r\n]+$/g;

function sha256Hex(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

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

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}

function parseTs(text) {
  if (typeof text !== "string") return null;
  const m = TS_RE.exec(text);
  if (!m) return null;
  const seconds = BigInt(m[1]);
  const frac = (m[2] ?? "").padEnd(9, "0");
  return seconds * NS_PER_SECOND + BigInt(frac);
}

function formatNs(ns) {
  const negative = ns < 0n;
  const abs = negative ? -ns : ns;
  const seconds = abs / NS_PER_SECOND;
  const frac = String(abs % NS_PER_SECOND).padStart(9, "0");
  return (negative ? "-" : "") + seconds.toString() + "." + frac;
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

/**
 * cg-x402-txkey-canon/1. The ONLY spelling fold in this module, named and
 * versioned so a search key never changes form silently. Rules, in order:
 *   1. trim leading/trailing ASCII whitespace;
 *   2. a Hedera-shaped identity (payer account + validStart) written with
 *      mirror dashes or with SDK "@" and "." folds only the separators;
 *      canonical form is payer@seconds.fraction with the fraction digits
 *      unchanged (no numeric rewrite, so a lost trailing digit is NOT
 *      folded into the full nanosecond spelling);
 *   3. a 0x-prefixed 32-byte hex hash folds the 0X prefix and hex case to
 *      lowercase 0x + 64 hex; the raw form is always preserved;
 *   4. everything else (including base58, which is case-sensitive) is only
 *      whitespace-trimmed — no case folding.
 */
export function canonicalizeTxKey(raw) {
  const rawText = typeof raw === "string" ? raw : "";
  const trimmed = rawText.replace(WS_EDGES_RE, "");
  let canonical = trimmed;
  let rule = "trim-only";
  const hedera = HEDERA_ID_RE.exec(trimmed);
  if (hedera) {
    canonical = `${hedera[1]}@${hedera[3]}.${hedera[5]}`;
    rule = "hedera-identity-separators";
  } else if (EVM_HASH_RE.test(trimmed)) {
    canonical = "0x" + trimmed.slice(2).toLowerCase();
    rule = "evm-txhash-lowercase";
  }
  return {
    raw: rawText,
    canonical,
    folded: canonical !== rawText,
    ruleId: CANONICALIZATION.id,
    ruleVersion: CANONICALIZATION.version,
    rule,
  };
}

/** True only when edit distance between a and b is exactly 1. */
export function isEditDistanceOne(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a === b) return false;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > 1) return false;
  if (la === lb) {
    let diffs = 0;
    for (let i = 0; i < la; i += 1) {
      if (a[i] !== b[i]) {
        diffs += 1;
        if (diffs > 1) return false;
      }
    }
    return diffs === 1;
  }
  const shorter = la < lb ? a : b;
  const longer = la < lb ? b : a;
  let i = 0;
  let j = 0;
  let skipped = false;
  while (i < shorter.length && j < longer.length) {
    if (shorter[i] === longer[j]) {
      i += 1;
      j += 1;
      continue;
    }
    if (skipped) return false;
    skipped = true;
    j += 1;
  }
  return true;
}

function parseReadPosition(rp) {
  if (rp === undefined || rp === null) return { status: "absent", value: null };
  if (!isObject(rp)) return { status: "malformed", value: null };
  if (!nonEmpty(rp.node) || parseIsoSeconds(rp.at) === null) {
    return { status: "malformed", value: null };
  }
  return { status: "present", value: { node: rp.node, at: rp.at } };
}

function emptyResult(caseId) {
  return {
    caseId,
    verdict: "invalid_attempt",
    action: "reject_input",
    reason: "invalid_attempt",
    holdCause: null,
    settlementOutcome: "unknown",
    resignPermitted: false,
    newAuthorizationRequired: false,
    recommendedNextStep: "fix_input_no_retry",
    proposedRetry: null,
    resultTextIgnored: false,
    legacyGrading: null,
    balanceStatus: "not_supplied",
    balanceDelta: null,
    balanceMatchesAmount: null,
    railStatus: "not_supplied",
    railMatchedEntries: 0,
    railTransactionId: null,
    railResultCode: null,
    railBinding: null,
    railBindingPrint: null,
    nearEntries: [],
    nearPrintAudience: "key_supplier_only",
    nearScope: { ...NEAR_SCOPE, fields: [...NEAR_SCOPE.fields] },
    finalityClaim: null,
    coverageClaim: null,
    readPosition: null,
    validUntil: null,
    coveredThrough: null,
    coverageMinusValidUntilSeconds: null,
    conflicts: [],
    waitCount: 0,
    waitStatusCounts: {},
    waitFirstAt: null,
    waitLastAt: null,
    waitSpanSeconds: null,
    waitMaxRetryAfterSeconds: null,
    waitPolicy: null,
  };
}

function summarizeWait(input, out) {
  const list = input.waitObservations;
  if (list === undefined || !Array.isArray(list)) return;
  const parsed = [];
  for (const item of list) {
    if (!isObject(item)) return;
    const at = parseIsoSeconds(item.at);
    if (at === null || !Number.isInteger(item.status)) return;
    let retry = null;
    if (item.retryAfterSeconds !== undefined) {
      if (!Number.isInteger(item.retryAfterSeconds) || item.retryAfterSeconds < 0) return;
      retry = item.retryAfterSeconds;
    }
    parsed.push({ status: item.status, at, atText: item.at, retry });
  }
  const statusCounts = {};
  for (const row of parsed) {
    const key = String(row.status);
    statusCounts[key] = (statusCounts[key] ?? 0) + 1;
  }
  const sorted = [...parsed].sort((a, b) => a.at - b.at);
  const first = sorted[0];
  const last = sorted[sorted.length - 1];
  const retries = parsed.filter((r) => r.retry !== null).map((r) => r.retry);
  out.waitCount = parsed.length;
  out.waitStatusCounts = statusCounts;
  out.waitFirstAt = first.atText;
  out.waitLastAt = last.atText;
  out.waitSpanSeconds = last.at - first.at;
  out.waitMaxRetryAfterSeconds = retries.length > 0 ? Math.max(...retries) : null;
}

function summarizePolicy(input, out) {
  const p = input.waitPolicy;
  if (p === undefined) return;
  if (
    isObject(p) &&
    Number.isInteger(p.pollIntervalSeconds) &&
    p.pollIntervalSeconds > 0 &&
    Number.isInteger(p.holdMaxSeconds) &&
    p.holdMaxSeconds >= 0 &&
    nonEmpty(p.source)
  ) {
    out.waitPolicy = {
      pollIntervalSeconds: p.pollIntervalSeconds,
      holdMaxSeconds: p.holdMaxSeconds,
      source: p.source,
    };
  }
}

/**
 * Grade a verdict row that carries no hold cause. A row issued before causes
 * were printed is not evidence for either cause: absence of a cause is a fact
 * about the record, not a gap for the reader to fill. The pre-v0.3 reason
 * rail_lookup_unfinalized is explicitly not re-graded: it named both cases.
 */
export function gradeLegacyRow(record) {
  const row = isObject(record) ? record : {};
  const recorded = typeof row.holdCause === "string" && row.holdCause.length > 0 ? row.holdCause : null;
  const legacyConflated = row.reason === "rail_lookup_unfinalized";
  if (recorded !== null && !legacyConflated) {
    return {
      gradedAs: recorded,
      holdCause: recorded,
      regradePermitted: false,
      reason: "cause_recorded",
      rowVerdict: typeof row.verdict === "string" ? row.verdict : null,
      rowReason: typeof row.reason === "string" ? row.reason : null,
    };
  }
  return {
    gradedAs: "unknown_cause",
    holdCause: "unknown_cause",
    regradePermitted: false,
    reason: legacyConflated
      ? "legacy_reason_conflates_undeclared_and_declared_unfinalized"
      : "cause_not_recorded",
    rowVerdict: typeof row.verdict === "string" ? row.verdict : null,
    rowReason: typeof row.reason === "string" ? row.reason : null,
  };
}

function applyBoundEntry(out, tx, binding, bindingPrint) {
  out.railBinding = binding;
  out.railBindingPrint = bindingPrint;
  const consensus = parseTs(tx.consensusTimestamp);
  if (consensus !== null && nonEmpty(tx.result)) {
    out.railResultCode = tx.result;
    out.railTransactionId = tx.transactionId;
    out.railStatus = tx.result === "SUCCESS" ? "settled" : "landed_failed";
  }
}

function classifyAbsence(out, lookup, validUntilNs) {
  if (lookup === undefined) {
    out.railStatus = "coverage_absent";
    return;
  }
  if (!isObject(lookup)) {
    out.railStatus = "lookup_malformed";
    return;
  }
  // Attribution: the finality field is the caller's claim, never the checker's.
  if (!hasOwn(lookup, "finalized")) {
    out.finalityClaim = { present: false, value: null, source: null, verifiedByChecker: false };
  } else {
    const raw = lookup.finalized;
    out.finalityClaim = {
      present: true,
      value: typeof raw === "boolean" ? raw : "invalid",
      source: "caller",
      verifiedByChecker: false,
    };
  }
  const coveredNs = parseTs(lookup.coveredThroughConsensusTimestamp);
  if (coveredNs === null) {
    out.railStatus = "lookup_malformed";
    return;
  }
  out.coveredThrough = formatNs(coveredNs);
  out.coverageMinusValidUntilSeconds = formatNs(coveredNs - validUntilNs);
  out.coverageClaim = { coveredThrough: out.coveredThrough, source: "caller" };

  if (!hasOwn(lookup, "finalized")) {
    out.railStatus = "finality_undeclared";
    return;
  }
  if (typeof lookup.finalized !== "boolean") {
    out.railStatus = "finality_malformed";
    return;
  }
  if (lookup.finalized !== true) {
    out.railStatus = "finality_declared_unfinalized";
    return;
  }
  if (coveredNs < validUntilNs) {
    out.railStatus = "absent_within_coverage";
    return;
  }
  const rp = parseReadPosition(lookup.readPosition);
  if (rp.status === "absent") {
    out.railStatus = "read_position_absent";
    return;
  }
  if (rp.status === "malformed") {
    out.railStatus = "read_position_malformed";
    return;
  }
  out.readPosition = { node: rp.value.node, at: rp.value.at, source: "caller" };
  out.railStatus = "absent_after_coverage";
}

export function evaluateResignEvidence(input, caseId = null) {
  const out = emptyResult(caseId);
  if (!isObject(input)) return out;

  if (hasOwn(input, "legacyRow")) {
    const legacy = gradeLegacyRow(input.legacyRow);
    out.verdict = "legacy_row_not_regradable";
    out.action = "hold_legacy_unknown_cause";
    out.reason = "unknown_cause";
    out.holdCause = "unknown_cause";
    out.settlementOutcome = "unknown";
    out.resignPermitted = false;
    out.newAuthorizationRequired = false;
    out.recommendedNextStep = "treat_as_legacy_unknown_cause_no_regrade";
    out.legacyGrading = legacy;
    return out;
  }

  if (typeof input.resultText === "string") out.resultTextIgnored = true;
  if (input.proposedRetry === "same_payload" || input.proposedRetry === "fresh_signature") {
    out.proposedRetry = input.proposedRetry;
  }
  summarizeWait(input, out);
  summarizePolicy(input, out);

  const attempt = input.attempt;
  if (
    !isObject(attempt) ||
    !nonEmpty(attempt.purchaseId) ||
    !nonEmpty(attempt.network) ||
    !nonEmpty(attempt.asset) ||
    !nonEmpty(attempt.payer) ||
    !POS_INT_RE.test(attempt.amount ?? "") ||
    !nonEmpty(attempt.transactionId)
  ) {
    return out;
  }
  if (
    typeof attempt.validDurationSeconds !== "string" ||
    !POS_INT_RE.test(attempt.validDurationSeconds) ||
    Number(attempt.validDurationSeconds) > 180
  ) {
    out.reason = "invalid_attempt";
    return out;
  }
  const validStart = parseTs(attempt.validStartTimestamp);
  if (validStart === null) return out;
  const durationSeconds = BigInt(attempt.validDurationSeconds);
  const validUntilNs = validStart + durationSeconds * NS_PER_SECOND;
  const amount = BigInt(attempt.amount);
  out.validUntil = formatNs(validUntilNs);

  // ---- balance evidence ---------------------------------------------------
  let balanceStatus = "not_supplied";
  let balanceDelta = null;
  let balanceMatches = null;
  const balance = input.balance;
  if (balance !== undefined) {
    balanceStatus = "malformed";
    if (isObject(balance)) {
      const beforeOk = typeof balance.before === "string" && INT_RE.test(balance.before);
      const afterOk = typeof balance.after === "string" && INT_RE.test(balance.after);
      const bound = balance.asset === attempt.asset && balance.payer === attempt.payer;
      if (beforeOk && afterOk && bound && BigInt(balance.before) >= 0n && BigInt(balance.after) >= 0n) {
        const delta = BigInt(balance.before) - BigInt(balance.after);
        balanceDelta = delta.toString();
        balanceMatches = delta === amount;
        balanceStatus = balanceMatches ? "settled" : "not_observed";
      }
    }
  }
  out.balanceStatus = balanceStatus;
  out.balanceDelta = balanceDelta;
  out.balanceMatchesAmount = balanceMatches;

  // ---- rail evidence ------------------------------------------------------
  let railStatus = "not_supplied";
  let matchedEntries = 0;
  const rail = input.rail;
  if (rail !== undefined) {
    railStatus = "malformed";
    if (isObject(rail) && Array.isArray(rail.transactions)) {
      const rawKey = attempt.transactionId;
      const key = canonicalizeTxKey(rawKey);
      const txs = rail.transactions.filter((tx) => isObject(tx) && nonEmpty(tx.transactionId));
      const exactMatches = txs.filter((tx) => tx.transactionId === rawKey);
      const formatMatches = txs.filter(
        (tx) => tx.transactionId !== rawKey && canonicalizeTxKey(tx.transactionId).canonical === key.canonical,
      );
      const identityMatches = [...exactMatches, ...formatMatches];
      matchedEntries = identityMatches.length;

      if (matchedEntries > 1) {
        const binding = exactMatches.length > 0 ? "exact" : "format_equivalent";
        railStatus = "ambiguous";
        out.railBinding = binding;
        out.railBindingPrint = {
          rawKey,
          canonicalKey: key.canonical,
          canonicalization: { id: CANONICALIZATION.id, version: CANONICALIZATION.version },
          copies: identityMatches.map((tx) => ({
            transactionId: tx.transactionId,
            canonical: canonicalizeTxKey(tx.transactionId).canonical,
          })),
          rawAndCanonicalPrinted: true,
          silentNormalization: false,
          everyCopyFlagged: true,
        };
      } else if (matchedEntries === 1) {
        const tx = identityMatches[0];
        if (exactMatches.length === 1) {
          applyBoundEntry(out, tx, "exact", null);
        } else {
          applyBoundEntry(out, tx, "format_equivalent", {
            rawKey,
            canonicalKey: key.canonical,
            rawEntryId: tx.transactionId,
            canonicalEntryId: canonicalizeTxKey(tx.transactionId).canonical,
            canonicalization: { id: CANONICALIZATION.id, version: CANONICALIZATION.version },
            rawAndCanonicalPrinted: true,
            silentNormalization: false,
          });
        }
        railStatus = out.railStatus;
      } else {
        // Zero exact and zero format-equivalent entries. Before absence can
        // be read as a proof about the payment, ask whether the search key
        // sits one edit away from an entry in the pinned near scope.
        const near = txs.filter((tx) => isEditDistanceOne(rawKey, tx.transactionId));
        out.nearEntries = near.map((tx) => ({ transactionId: tx.transactionId, distance: 1 }));
        if (near.length === 1) {
          railStatus = "near_entry_present";
        } else if (near.length > 1) {
          railStatus = "near_entries_ambiguous";
        } else {
          classifyAbsence(out, rail.lookup, validUntilNs);
          railStatus = out.railStatus;
        }
      }
    }
  }
  out.railStatus = railStatus;
  out.railMatchedEntries = matchedEntries;

  // ---- conflict and decision ---------------------------------------------
  const conflicts = [];
  if (balanceStatus === "malformed") conflicts.push("balance_malformed");
  if (railStatus === "malformed") conflicts.push("rail_malformed");
  if (balanceStatus === "settled" && railStatus === "absent_after_coverage") {
    conflicts.push("balance_settled_vs_rail_absent_after_coverage");
  }
  if (balanceStatus === "settled" && railStatus === "landed_failed") {
    conflicts.push("balance_settled_vs_rail_landed_failed");
  }
  if (balanceStatus === "settled" && railStatus === "ambiguous") {
    conflicts.push("balance_settled_vs_rail_ambiguous");
  }
  out.conflicts = conflicts;

  if (conflicts.length > 0) {
    out.verdict = "evidence_conflict";
    out.action = "hold_conflict";
    out.reason = conflicts[0];
    out.holdCause = conflicts[0];
    out.settlementOutcome = "unknown";
    out.resignPermitted = false;
    out.newAuthorizationRequired = false;
    out.recommendedNextStep = "manual_reconcile_no_retry";
    return out;
  }

  if (railStatus === "settled" || balanceStatus === "settled") {
    out.verdict = "settled_confirmed";
    out.action = "stop_settled";
    out.reason = railStatus === "settled" ? "rail_success_bound" : "balance_delta_match";
    out.settlementOutcome = "settled";
    out.resignPermitted = false;
    out.newAuthorizationRequired = false;
    out.recommendedNextStep = "treat_as_paid_reconcile_delivery";
    return out;
  }

  if (railStatus === "landed_failed") {
    out.verdict = "landed_failed";
    out.action = "new_authorization_required";
    out.reason = "rail_result_failed";
    out.settlementOutcome = "landed_failed";
    out.resignPermitted = true;
    out.newAuthorizationRequired = true;
    out.recommendedNextStep = "fresh_authorization_after_recording_failed_tx";
    return out;
  }

  if (railStatus === "absent_after_coverage" && balanceStatus !== "settled") {
    out.verdict = "not_landed_proven_per_caller_claim";
    out.action = "retry_never_landed";
    out.reason = "rail_absent_after_coverage_under_caller_finality_claim";
    out.settlementOutcome = "not_landed";
    out.resignPermitted = true;
    out.newAuthorizationRequired = true;
    out.recommendedNextStep = "fresh_authorization_with_new_validity_window";
    return out;
  }

  out.verdict = "pending_unknown";
  out.action = "hold_unknown";
  out.settlementOutcome = "unknown";
  out.resignPermitted = false;
  out.newAuthorizationRequired = false;
  out.recommendedNextStep = "hold_reservation_and_reconcile";

  const byRail = {
    near_entry_present: ["rail_near_entry_present", "near_entry_present"],
    near_entries_ambiguous: ["rail_near_entries_ambiguous", "near_entries_ambiguous"],
    absent_within_coverage: ["rail_absent_within_coverage", "coverage_short"],
    coverage_absent: ["rail_coverage_absent", "coverage_absent"],
    lookup_malformed: ["rail_lookup_malformed", "lookup_malformed"],
    finality_undeclared: ["rail_finality_undeclared", "finality_undeclared"],
    finality_declared_unfinalized: ["rail_finality_declared_unfinalized", "finality_declared_unfinalized"],
    finality_malformed: ["rail_finality_malformed", "finality_malformed"],
    read_position_absent: ["rail_read_position_absent", "read_position_absent"],
    read_position_malformed: ["rail_read_position_malformed", "read_position_malformed"],
    ambiguous: [
      railBindingIsFormatOnly(out) ? "rail_format_equivalent_ambiguous" : "rail_ambiguous",
      "rail_ambiguous",
    ],
    malformed: ["rail_malformed", "rail_malformed"],
  };
  if (hasOwn(byRail, railStatus)) {
    out.reason = byRail[railStatus][0];
    out.holdCause = byRail[railStatus][1];
  } else if (balanceStatus === "malformed") {
    out.reason = "balance_malformed";
    out.holdCause = "balance_malformed";
  } else if (balanceStatus === "not_observed" && railStatus === "not_supplied") {
    out.reason = "balance_not_observed_no_rail_coverage";
    out.holdCause = "balance_not_observed";
  } else if (out.resultTextIgnored) {
    out.reason = "result_text_not_evidence";
    out.holdCause = "result_text_only";
  } else {
    out.reason = "no_money_evidence";
    out.holdCause = "no_money_evidence";
  }
  return out;
}

function railBindingIsFormatOnly(out) {
  return out.railBinding === "format_equivalent";
}

const ABSENCE_PATH_STATUSES = [
  "near_entry_present",
  "near_entries_ambiguous",
  "coverage_absent",
  "coverage_malformed",
  "lookup_malformed",
  "finality_undeclared",
  "finality_declared_unfinalized",
  "finality_malformed",
  "absent_within_coverage",
  "read_position_absent",
  "read_position_malformed",
  "absent_after_coverage",
];

export function branchSummary(report) {
  const rowsByRailStatus = {};
  const rowsByHoldCause = {};
  let absenceClaims = 0;
  let withNearEntry = 0;
  for (const c of report.cases ?? []) {
    const r = c.result ?? {};
    if (typeof r.railStatus === "string") {
      rowsByRailStatus[r.railStatus] = (rowsByRailStatus[r.railStatus] ?? 0) + 1;
    }
    if (typeof r.holdCause === "string") {
      rowsByHoldCause[r.holdCause] = (rowsByHoldCause[r.holdCause] ?? 0) + 1;
    }
    if (ABSENCE_PATH_STATUSES.includes(r.railStatus)) {
      absenceClaims += 1;
      if (r.railStatus === "near_entry_present" || r.railStatus === "near_entries_ambiguous") {
        withNearEntry += 1;
      }
    }
  }
  return {
    scope: { ...NEAR_SCOPE, fields: [...NEAR_SCOPE.fields] },
    absenceClaims,
    absenceClaimsWithNearEntry: withNearEntry,
    nearBranchRatio: `${withNearEntry}/${absenceClaims}`,
    rowsByRailStatus,
    rowsByHoldCause,
    audienceNote:
      "Near-entry ids are printed per case to the party who supplied the search key only. This summary carries counts and the pinned scope only.",
  };
}

export function publicReport(report) {
  const copy = JSON.parse(JSON.stringify(report));
  for (const c of copy.cases ?? []) {
    if (Array.isArray(c.result?.nearEntries) && c.result.nearEntries.length > 0) {
      c.result.nearEntries = c.result.nearEntries.map((e) => ({ redacted: true, distance: e.distance }));
      c.result.nearEntriesRedacted = true;
    }
  }
  return copy;
}

export function runPacket(packet) {
  const vectors = Array.isArray(packet?.vectors) ? packet.vectors : [];
  const cases = [];
  let passed = 0;
  for (const vector of vectors) {
    const actual = evaluateResignEvidence(vector.input, vector.id ?? null);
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
    process.stderr.write("usage: resign-evidence-v03.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write("resign-evidence-v03: cannot read packet: " + (err && err.message ? err.message : err) + "\n");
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
