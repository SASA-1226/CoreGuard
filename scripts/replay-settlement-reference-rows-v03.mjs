#!/usr/bin/env node
/**
 * replay-settlement-reference-rows-v03.mjs — grade captured production rows
 * against CG-X402-SETTLEMENT-REFERENCE/1 packet cut v0.3.
 *
 * Input contract: CG-X402-SETTLEMENT-REFERENCE-ROW-INTAKE/1
 *   {
 *     "rowsSchema": "CG-X402-SETTLEMENT-REFERENCE-ROW-INTAKE/1",
 *     "packetId": "x402-settlement-reference-v0.3",
 *     "source": { "capturedFrom": "...", "capturedAt": "...", "edited": false },
 *     "rows": [
 *       { "rowId": "...", "payload": { ...input to gradeSettleResponse... },
 *         "production": { "referenceGrade": "typed", "gradeReason": "ok",
 *                         "actionable": true, "hold": false, "outcome": "settled",
 *                         "nonTerminal": false } }
 *     ]
 *   }
 *
 * Offline, deterministic. Payloads printed by digest only.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  PACKET_ID,
  SPEC,
  canonicalJson,
  gradeSettleResponse,
  summarizeSettle,
} from "../packages/x402/settlement-reference-v03.mjs";

export const ROWS_SCHEMA = "CG-X402-SETTLEMENT-REFERENCE-ROW-INTAKE/1";
export const REPORT_SCHEMA = "CG-X402-SETTLEMENT-REFERENCE-REPLAY-REPORT/1";

export const REPLAY_BOUNDARY =
  "Captured seller rows only: the SettleResponse evidence graded and the reference grade the seller recorded. Payloads printed by digest only. No network, no chain client, no signer, no settlement. A match means production and packet agree on this row, never that the reference is safe. VERIFIED != SAFE; PASS != SAFE.";

export const DISCIPLINES = Object.freeze([
  "typed_reference_only_actionable_when_settled",
  "malformed_holds_and_is_not_actionable",
  "unknown_is_not_a_hold_and_not_actionable",
  "none_declared_is_absence_not_success",
  "envelope_malformed_fails_closed",
  "disagreement_between_legacy_and_typed_is_published",
  "matches_published_beside_disagreements",
]);

const DISCIPLINE_BY_CLASS = Object.freeze({
  typed_reference: "typed_reference_only_actionable_when_settled",
  malformed_reference: "malformed_holds_and_is_not_actionable",
  unknown_reference: "unknown_is_not_a_hold_and_not_actionable",
  none_declared_absence: "none_declared_is_absence_not_success",
  malformed_envelope: "envelope_malformed_fails_closed",
  legacy_typed_disagreement: "disagreement_between_legacy_and_typed_is_published",
});

function isObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function nonEmpty(v) { return typeof v === "string" && v.length > 0; }
function sha256Hex(text) { return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex"); }

export function payloadDigest(payload) { return sha256Hex(canonicalJson(payload)); }

export function classifyRow(result) {
  if (result.outcome === "malformed_envelope") return "malformed_envelope";
  if (result.disagreement) return "legacy_typed_disagreement";
  if (result.referenceGrade === "typed") return "typed_reference";
  if (result.referenceGrade === "malformed") return "malformed_reference";
  if (result.referenceGrade === "unknown") return "unknown_reference";
  if (result.referenceGrade === "none_declared") return "none_declared_absence";
  return "malformed_envelope";
}

export function disciplineFor(rowClass) { return DISCIPLINE_BY_CLASS[rowClass] ?? "other"; }

export function rowInvariant(result) {
  const rowClass = classifyRow(result);
  const hold = result.hold === true;
  const actionable = result.actionable === true;
  const outcome = result.outcome;
  switch (rowClass) {
    case "typed_reference":
      return { rule: "typed_reference_is_never_a_hold", holds: hold === false };
    case "malformed_reference":
      return { rule: "malformed_reference_holds_and_is_not_actionable", holds: hold === true && actionable === false };
    case "unknown_reference":
      return { rule: "unknown_reference_is_not_a_hold_and_not_actionable", holds: hold === false && actionable === false };
    case "none_declared_absence":
      return { rule: "none_declared_is_actionable_only_when_settled", holds: hold === false && actionable === (outcome === "settled") };
    case "malformed_envelope":
      return { rule: "malformed_envelope_holds_fail_closed", holds: hold === true };
    case "legacy_typed_disagreement":
      return { rule: "disagreement_between_legacy_and_typed_holds", holds: hold === true && result.disagreement !== null };
    default:
      return { rule: "unknown_class", holds: false };
  }
}

function compareField(result, production, field, resultValue) {
  const notes = [];
  let match = true;
  if (Object.prototype.hasOwnProperty.call(production, field) && production[field] !== undefined && production[field] !== null) {
    if (production[field] !== resultValue) { match = false; notes.push(`${field}_differs`); }
  }
  return { match, notes };
}

export function productionComparison(result, production) {
  const notes = [];
  let match = true;
  const fields = [
    ["referenceGrade", result.referenceGrade],
    ["gradeReason", result.gradeReason],
    ["actionable", result.actionable],
    ["hold", result.hold],
    ["outcome", result.outcome],
    ["nonTerminal", result.nonTerminal],
  ];
  for (const [name, val] of fields) {
    const r = compareField(result, production, name, val);
    if (!r.match) { match = false; notes.push(...r.notes); }
  }
  // disagreement presence
  if (Object.prototype.hasOwnProperty.call(production, "hasDisagreement")) {
    const expected = production.hasDisagreement === true;
    const actual = result.disagreement !== null && result.disagreement !== undefined;
    if (expected !== actual) { match = false; notes.push("disagreement_presence_differs"); }
  }
  return { match, notes };
}

export function replayRows(intake) {
  if (!isObject(intake)) throw new Error("rows file is not a JSON object");
  if (intake.rowsSchema !== ROWS_SCHEMA) throw new Error(`rowsSchema must be ${ROWS_SCHEMA}`);
  if (intake.packetId !== PACKET_ID) throw new Error(`packetId must be ${PACKET_ID}`);
  if (!isObject(intake.source)) throw new Error("source must be an object naming where the rows came from");
  if (!nonEmpty(intake.source.capturedFrom)) throw new Error("source.capturedFrom must be a non-empty string");
  if (!nonEmpty(intake.source.capturedAt)) throw new Error("source.capturedAt must be a non-empty string");
  if (intake.source.edited === true) throw new Error("source.edited is true: rows must be replayed unedited");
  if (!Array.isArray(intake.rows) || intake.rows.length === 0) throw new Error("rows must be a non-empty array");

  const seen = new Set();
  const rows = [];
  for (const row of intake.rows) {
    if (!isObject(row)) throw new Error("every row must be an object");
    if (!nonEmpty(row.rowId)) throw new Error("every row needs a non-empty rowId");
    if (seen.has(row.rowId)) throw new Error(`duplicate rowId: ${row.rowId}`);
    seen.add(row.rowId);
    if (!isObject(row.payload)) throw new Error(`row ${row.rowId}: payload must be the captured evidence object`);
    if (!isObject(row.production)) throw new Error(`row ${row.rowId}: production must be an object`);
    if (typeof row.production.referenceGrade !== "string") throw new Error(`row ${row.rowId}: production.referenceGrade must be a string`);

    const result = summarizeSettle(gradeSettleResponse(row.payload));
    const rowClass = classifyRow(result);
    const invariant = rowInvariant(result);
    const comparison = productionComparison(result, row.production);
    rows.push({
      rowId: row.rowId,
      payloadSha256: payloadDigest(row.payload),
      class: rowClass,
      discipline: disciplineFor(rowClass),
      packet: {
        outcome: result.outcome,
        errorReason: result.errorReason,
        nonTerminal: result.nonTerminal,
        referenceGrade: result.referenceGrade,
        gradeReason: result.gradeReason,
        checkable: result.checkable,
        canonicalRule: result.canonicalRule,
        checkableFields: result.checkableFields,
        actionable: result.actionable,
        hold: result.hold,
        disagreement: result.disagreement,
        invariantRule: invariant.rule,
        invariantHolds: invariant.holds,
      },
      production: {
        referenceGrade: row.production.referenceGrade,
        gradeReason: typeof row.production.gradeReason === "string" ? row.production.gradeReason : null,
        actionable: typeof row.production.actionable === "boolean" ? row.production.actionable : null,
        hold: typeof row.production.hold === "boolean" ? row.production.hold : null,
        outcome: typeof row.production.outcome === "string" ? row.production.outcome : null,
        nonTerminal: typeof row.production.nonTerminal === "boolean" ? row.production.nonTerminal : null,
      },
      productionMatch: comparison.match,
      comparisonNotes: comparison.notes,
      disagreement: comparison.match ? null : {
        rowId: row.rowId,
        payloadSha256: payloadDigest(row.payload),
        packetReferenceGrade: result.referenceGrade,
        productionReferenceGrade: row.production.referenceGrade,
        packetGradeReason: result.gradeReason,
        productionGradeReason: row.production.gradeReason ?? null,
        notes: comparison.notes,
      },
    });
  }

  const disagreements = rows.filter((r) => r.productionMatch === false).map((r) => r.disagreement);
  const matches = rows.filter((r) => r.productionMatch === true).length;
  const invariantFailures = rows.filter((r) => r.packet.invariantHolds === false).map((r) => r.rowId);
  const boundaryRows = rows.filter((r) => r.class === "legacy_typed_disagreement" || r.class === "malformed_reference").map((r) => r.rowId);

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
    packetBoundary: CLAIM_BOUNDARY,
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
      observationWindowSeconds: null,
      byDiscipline,
    },
    invariantFailuresList: invariantFailures,
  };
}

function main(argv) {
  const idx = argv.indexOf("--rows");
  const rowsPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!rowsPath) {
    process.stderr.write("usage: replay-settlement-reference-rows-v03.mjs --rows <path>\n");
    process.exitCode = 2;
    return;
  }
  let intake;
  try { intake = JSON.parse(readFileSync(rowsPath, "utf8")); }
  catch (err) { process.stderr.write("replay: cannot read rows: " + (err && err.message ? err.message : err) + "\n"); process.exitCode = 2; return; }
  let report;
  try { report = replayRows(intake); }
  catch (err) { process.stderr.write("replay: " + (err && err.message ? err.message : err) + "\n"); process.exitCode = 2; return; }
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.invariantFailures.length === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
