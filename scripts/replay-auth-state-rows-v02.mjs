#!/usr/bin/env node
/**
 * replay-auth-state-rows-v02.mjs — grade captured production rows against
 * CG-X402-AUTH-STATE/1 packet cut v0.2 (spec/x402-auth-state-v0.2.json).
 *
 * The January rows from x402 issue #4293 are captured by the seller: the raw
 * evidence payload the server graded, the HTTP status it answered, and the
 * chain timestamps. This tool replays each captured payload through the packet
 * evaluator and publishes, row by row, where production and the packet agree
 * and where they differ. A difference is DATA, not a crash: it names the row,
 * the two answers, and the 60-second boundary position.
 *
 * Invariants that must hold in the packet itself are checked per row. A row
 * whose packet answer breaks its own boundary rule fails the run (exit 1):
 * that means the capture or the row shape is wrong, never that the rule moved.
 *
 * Input contract: CG-X402-AUTH-STATE-ROW-INTAKE/1
 *   {
 *     "rowsSchema": "CG-X402-AUTH-STATE-ROW-INTAKE/1",
 *     "packetId": "x402-auth-state-v0.2",
 *     "source": { "capturedFrom": "...", "capturedAt": "...", "edited": false },
 *     "rows": [
 *       {
 *         "rowId": "...",
 *         "payload": { ...evidence exactly as captured... },
 *         "production": { "httpStatus": 409, "retryAfter": "2",
 *                         "freshAttemptAllowed": false }
 *       }
 *     ]
 *   }
 *
 * Nothing edited before replay: `source.edited: true` is refused. Payloads are
 * printed by digest only, so a raw capture is never re-published in a report.
 *
 * Offline, deterministic, caller-supplied rows only. No network, no mirror-node
 * re-read, no RPC, no wallet, no settlement, no wall clock.
 * VERIFIED != SAFE; PASS != SAFE.
 *
 * Usage:
 *   node scripts/replay-auth-state-rows-v02.mjs --rows examples/x402-auth-state-intake/synthetic-rows.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  OBSERVATION_WINDOW_SECONDS,
  PACKET_ID,
  SPEC,
  canonicalJson,
  evaluateAuthState,
} from "../packages/x402/auth-state-v02.mjs";

export const ROWS_SCHEMA = "CG-X402-AUTH-STATE-ROW-INTAKE/1";
export const REPORT_SCHEMA = "CG-X402-AUTH-STATE-REPLAY-REPORT/1";

export const REPLAY_BOUNDARY =
  "Captured seller rows only: the evidence payload the server graded, the HTTP status it answered and caller-supplied chain timestamps. Payloads are printed by digest only. No network, no mirror-node re-read, no RPC, no wallet, no settlement and no wall clock. A match means production and packet agree on this row, never that the row is safe. VERIFIED != SAFE; PASS != SAFE.";

export const DISCIPLINES = Object.freeze([
  "bare_absence_never_earns_not_paid",
  "coverage_with_read_position_or_hold",
  "canceled_event_crossing_earns",
  "malformed_coverage_fails_closed",
  "matches_published_beside_disagreements",
]);

const DISCIPLINE_BY_CLASS = Object.freeze({
  malformed_coverage_fails_closed: "malformed_coverage_fails_closed",
  bare_absence_never_earns_not_paid: "bare_absence_never_earns_not_paid",
  coverage_with_read_position_earns: "coverage_with_read_position_or_hold",
  coverage_with_read_position_holds: "coverage_with_read_position_or_hold",
  canceled_event_crossing_earns: "canceled_event_crossing_earns",
  canceled_event_inside_window_holds: "canceled_event_crossing_earns",
  paid_event_decides: "event_decides_bit_does_not",
  already_paid_or_named_recovery: "event_decides_bit_does_not",
  unreadable_never_paid: "unreadable_never_paid",
  conflict_holds: "conflict_holds",
  no_event_read_available: "no_event_read_available",
});

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}

function sha256Hex(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

export function payloadDigest(payload) {
  return sha256Hex(canonicalJson(payload));
}

/** Deterministic class for a replayed row, read off the packet result. */
export function classifyRow(result) {
  if (result.verdict === "invalid_evidence") return "malformed_coverage_fails_closed";
  if (result.verdict === "event_conflict_hold") return "conflict_holds";
  if (result.eventSeen === "unreadable") return "unreadable_never_paid";
  if (result.eventSeen === "AuthorizationCanceled") {
    return result.statusCode === 402 ? "canceled_event_crossing_earns" : "canceled_event_inside_window_holds";
  }
  if (result.eventSeen === "AuthorizationUsed") return "paid_event_decides";
  if (result.verdict === "paid") return "already_paid_or_named_recovery";
  if (result.eventReadable === true && result.coverageProven === true) {
    return result.statusCode === 402 ? "coverage_with_read_position_earns" : "coverage_with_read_position_holds";
  }
  if (result.eventReadable === true) return "bare_absence_never_earns_not_paid";
  return "no_event_read_available";
}

export function disciplineFor(rowClass) {
  return DISCIPLINE_BY_CLASS[rowClass] ?? "other";
}

/**
 * The packet's own rule for this row class. A false `holds` is a capture or
 * row-shape defect: the boundary did not move because a row said so.
 */
export function rowInvariant(result) {
  const rowClass = classifyRow(result);
  const fresh = result.freshAttemptAllowed === true;
  const elapsed = result.elapsedChainSeconds;
  const atOrPast = typeof elapsed === "number" && elapsed >= OBSERVATION_WINDOW_SECONDS;

  switch (rowClass) {
    case "malformed_coverage_fails_closed":
      return {
        rule: "malformed_coverage_never_pays_never_allows_fresh_attempt",
        holds: result.statusCode === null && fresh === false && result.canStillBePaid === false,
      };
    case "bare_absence_never_earns_not_paid":
      return {
        rule: "bare_readable_absence_never_earns_402_without_coverage",
        holds: result.statusCode !== 402 && fresh === false && result.coverageProven === false,
      };
    case "coverage_with_read_position_earns":
      return {
        rule: "covered_readable_absence_earns_402_at_or_past_window",
        holds: result.statusCode === 402 && fresh === true && result.coverageProven === true && atOrPast,
      };
    case "coverage_with_read_position_holds":
      return {
        rule: "covered_read_inside_window_holds_409_without_fresh_attempt",
        holds: result.statusCode === 409 && fresh === false,
      };
    case "canceled_event_crossing_earns":
      return {
        rule: "canceled_event_at_or_past_window_earns_402_with_fresh_attempt",
        holds: result.statusCode === 402 && fresh === true && atOrPast,
      };
    case "canceled_event_inside_window_holds":
      return {
        rule: "canceled_event_inside_window_holds_409_without_fresh_attempt",
        holds: result.statusCode === 409 && fresh === false && atOrPast === false,
      };
    case "paid_event_decides":
      return { rule: "used_event_answers_paid_never_fresh_attempt", holds: result.statusCode === 200 && fresh === false };
    case "unreadable_never_paid":
      return { rule: "unreadable_never_200_never_fresh_attempt", holds: result.statusCode !== 200 && fresh === false };
    case "already_paid_or_named_recovery":
      return { rule: "server_state_paid_never_fresh_attempt", holds: result.statusCode === 200 && fresh === false };
    case "conflict_holds":
      return { rule: "conflict_never_pays_never_fresh_attempt", holds: result.statusCode === 503 && fresh === false };
    default:
      return { rule: "no_event_read_never_200_never_fresh_attempt", holds: result.statusCode !== 200 && fresh === false };
  }
}

/**
 * Production versus packet on one row. A numeric packet status must equal the
 * captured status. A packet refusal (null status) is satisfied only when
 * production refused to grade: 4xx/5xx except 402, which is itself a payment
 * decision (fresh attempt) and must never ride on invalid evidence.
 */
function isRefusalStatus(http) {
  return http >= 400 && http !== 402;
}

export function productionComparison(result, production) {
  const http = production.httpStatus;
  const notes = [];
  let match;
  if (typeof result.statusCode === "number") {
    match = http === result.statusCode;
    if (!match) notes.push("status_differs");
  } else if (isRefusalStatus(http)) {
    match = true;
    notes.push("fail_closed_refusal_status");
  } else if (http === 402) {
    match = false;
    notes.push("production_answered_402_on_invalid_evidence");
  } else {
    match = false;
    notes.push("production_not_fail_closed_on_invalid_evidence");
  }

  const packetRetry = result.headers && result.headers["Retry-After"];
  if (typeof packetRetry === "string" && typeof production.retryAfter === "string" && packetRetry !== production.retryAfter) {
    match = false;
    notes.push("retry_after_differs");
  }
  if (typeof production.freshAttemptAllowed === "boolean" && production.freshAttemptAllowed !== (result.freshAttemptAllowed === true)) {
    match = false;
    notes.push("fresh_attempt_flag_differs");
  }
  return { match, notes };
}

function fail(message) {
  const err = new Error(message);
  err.code = "INVALID_ROWS_FILE";
  return err;
}

export function replayRows(intake) {
  if (!isObject(intake)) throw fail("rows file is not a JSON object");
  if (intake.rowsSchema !== ROWS_SCHEMA) throw fail(`rowsSchema must be ${ROWS_SCHEMA}`);
  if (intake.packetId !== PACKET_ID) throw fail(`packetId must be ${PACKET_ID}`);
  if (!isObject(intake.source)) throw fail("source must be an object naming where the rows came from");
  if (!nonEmpty(intake.source.capturedFrom)) throw fail("source.capturedFrom must be a non-empty string");
  if (!nonEmpty(intake.source.capturedAt)) throw fail("source.capturedAt must be a non-empty string");
  if (intake.source.edited === true) throw fail("source.edited is true: rows must be replayed unedited");
  if (!Array.isArray(intake.rows) || intake.rows.length === 0) throw fail("rows must be a non-empty array");

  const seen = new Set();
  const rows = [];
  for (const row of intake.rows) {
    if (!isObject(row)) throw fail("every row must be an object");
    if (!nonEmpty(row.rowId)) throw fail("every row needs a non-empty rowId");
    if (seen.has(row.rowId)) throw fail(`duplicate rowId: ${row.rowId}`);
    seen.add(row.rowId);
    if (!isObject(row.payload)) throw fail(`row ${row.rowId}: payload must be the captured evidence object`);
    if (!isObject(row.production)) throw fail(`row ${row.rowId}: production must be an object`);
    if (typeof row.production.httpStatus !== "number") throw fail(`row ${row.rowId}: production.httpStatus must be a number`);

    const result = evaluateAuthState(row.payload, row.rowId);
    const rowClass = classifyRow(result);
    const invariant = rowInvariant(result);
    const comparison = productionComparison(result, row.production);
    const elapsed = result.elapsedChainSeconds;

    rows.push({
      rowId: row.rowId,
      payloadSha256: payloadDigest(row.payload),
      class: rowClass,
      discipline: disciplineFor(rowClass),
      packet: {
        verdict: result.verdict,
        statusCode: result.statusCode,
        state: result.state,
        reason: result.reason,
        freshAttemptAllowed: result.freshAttemptAllowed === true,
        coverageProven: result.coverageProven === true,
        readPosition: result.readPosition,
        elapsedChainSeconds: typeof elapsed === "number" ? elapsed : null,
        boundaryRow: elapsed === OBSERVATION_WINDOW_SECONDS || elapsed === OBSERVATION_WINDOW_SECONDS - 1,
        observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
        invariantRule: invariant.rule,
        invariantHolds: invariant.holds,
      },
      production: {
        httpStatus: row.production.httpStatus,
        retryAfter: typeof row.production.retryAfter === "string" ? row.production.retryAfter : null,
        freshAttemptAllowed:
          typeof row.production.freshAttemptAllowed === "boolean" ? row.production.freshAttemptAllowed : null,
      },
      productionMatch: comparison.match,
      comparisonNotes: comparison.notes,
      disagreement: comparison.match
        ? null
        : {
            rowId: row.rowId,
            payloadSha256: payloadDigest(row.payload),
            packetStatus: result.statusCode,
            productionStatus: row.production.httpStatus,
            packetReason: result.reason,
            elapsedChainSeconds: typeof elapsed === "number" ? elapsed : null,
            boundaryRow: elapsed === OBSERVATION_WINDOW_SECONDS || elapsed === OBSERVATION_WINDOW_SECONDS - 1,
            notes: comparison.notes,
          },
    });
  }

  const disagreements = rows.filter((r) => r.productionMatch === false).map((r) => r.disagreement);
  const matches = rows.filter((r) => r.productionMatch === true).length;
  const invariantFailures = rows.filter((r) => r.packet.invariantHolds === false).map((r) => r.rowId);
  const boundaryRows = rows.filter((r) => r.packet.boundaryRow).map((r) => r.rowId);

  const byDiscipline = {};
  for (const row of rows) {
    const key = row.discipline;
    if (!byDiscipline[key]) byDiscipline[key] = { rows: 0, matches: 0, disagreements: 0 };
    byDiscipline[key].rows += 1;
    if (row.productionMatch) byDiscipline[key].matches += 1;
    else byDiscipline[key].disagreements += 1;
  }

  return {
    schema: REPORT_SCHEMA,
    spec: SPEC,
    packetId: PACKET_ID,
    packetBoundary: BOUNDARY,
    replayBoundary: REPLAY_BOUNDARY,
    disciplines: [...DISCIPLINES],
    source: {
      capturedFrom: intake.source.capturedFrom,
      capturedAt: intake.source.capturedAt,
      edited: intake.source.edited === true,
    },
    rows,
    matches,
    disagreements,
    boundaryRows,
    invariantFailures,
    summary: {
      rows: rows.length,
      matches,
      disagreements: disagreements.length,
      invariantFailures: invariantFailures.length,
      matchesPublishedBesideDisagreements: true,
      boundaryRowsIncluded: boundaryRows.length > 0,
      observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
      byDiscipline,
    },
    invariantFailuresList: invariantFailures,
  };
}

function main(argv) {
  const idx = argv.indexOf("--rows");
  const rowsPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!rowsPath) {
    process.stderr.write("usage: replay-auth-state-rows-v02.mjs --rows <path>\n");
    process.exitCode = 2;
    return;
  }
  let intake;
  try {
    intake = JSON.parse(readFileSync(rowsPath, "utf8"));
  } catch (err) {
    process.stderr.write("replay: cannot read rows: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  let report;
  try {
    report = replayRows(intake);
  } catch (err) {
    process.stderr.write("replay: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.invariantFailures.length === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
