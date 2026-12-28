import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { canonicalJson } from "../../packages/x402/settlement-reference-v03.mjs";
import {
  DISCIPLINES,
  REPORT_SCHEMA,
  REPLAY_BOUNDARY,
  ROWS_SCHEMA,
  classifyRow,
  payloadDigest,
  productionComparison,
  replayRows,
  rowInvariant,
} from "../../scripts/replay-settlement-reference-rows-v03.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const ROWS_PATH = join(REPO, "examples", "x402-settlement-reference-intake", "synthetic-rows.json");
const INTAKE = JSON.parse(readFileSync(ROWS_PATH, "utf8"));
const REPORT = replayRows(INTAKE);
const BY_ID = new Map(REPORT.rows.map((r) => [r.rowId, r]));
const clone = (v) => JSON.parse(JSON.stringify(v));

test("settlement replay: synthetic intake replays 11 rows, 10 match, one counterexample published beside matches", () => {
  assert.equal(INTAKE.rowsSchema, ROWS_SCHEMA);
  assert.equal(REPORT.schema, REPORT_SCHEMA);
  assert.equal(REPORT.packetId, "x402-settlement-reference-v0.3");
  assert.equal(REPORT.rows.length, 11);
  assert.equal(REPORT.matches, 10);
  assert.equal(REPORT.disagreements.length, 1);
  assert.equal(REPORT.invariantFailures.length, 0);
  assert.equal(REPORT.summary.matchesPublishedBesideDisagreements, true);
  assert.deepEqual(REPORT.disciplines, [...DISCIPLINES]);
  assert.ok(REPLAY_BOUNDARY.includes("VERIFIED != SAFE"));

  const counter = REPORT.disagreements[0];
  assert.equal(counter.rowId, "counterexample-typed-claimed-malformed");
  assert.equal(counter.packetReferenceGrade, "typed");
  assert.equal(counter.productionReferenceGrade, "malformed");
});

test("settlement replay: typed reference is actionable only when settled", () => {
  const settled = BY_ID.get("typed-settled-eip155");
  assert.equal(settled.class, "typed_reference");
  assert.equal(settled.packet.referenceGrade, "typed");
  assert.equal(settled.packet.actionable, true);
  assert.equal(settled.packet.hold, false);
  assert.equal(settled.packet.outcome, "settled");
  assert.equal(settled.productionMatch, true);

  const pending = BY_ID.get("typed-pending-valid-reference");
  assert.equal(pending.class, "typed_reference");
  assert.equal(pending.packet.referenceGrade, "typed");
  assert.equal(pending.packet.actionable, false);
  assert.equal(pending.packet.nonTerminal, true);
  assert.equal(pending.packet.outcome, "pending");
  assert.equal(pending.productionMatch, true);
});

test("settlement replay: malformed holds and is not actionable", () => {
  const p = BY_ID.get("malformed-pending-without-transaction");
  assert.equal(p.class, "malformed_reference");
  assert.equal(p.packet.referenceGrade, "malformed");
  assert.equal(p.packet.gradeReason, "settlement_pending_without_transaction");
  assert.equal(p.packet.hold, true);
  assert.equal(p.packet.actionable, false);
  assert.equal(p.productionMatch, true);

  const bare = BY_ID.get("malformed-caip2-bare-prefix");
  assert.equal(bare.packet.gradeReason, "network_reference_invalid");
  assert.equal(bare.packet.hold, true);

  const sol = BY_ID.get("malformed-noncanonical-solana");
  assert.equal(sol.packet.gradeReason, "noncanonical_tx_hash");
  assert.equal(sol.packet.hold, true);
});

test("settlement replay: unknown is not a hold and not actionable", () => {
  const u = BY_ID.get("unknown-recognized-network-no-form");
  assert.equal(u.class, "unknown_reference");
  assert.equal(u.packet.referenceGrade, "unknown");
  assert.equal(u.packet.hold, false);
  assert.equal(u.packet.actionable, false);
  assert.equal(u.productionMatch, true);

  const t = BY_ID.get("unknown-unlisted-reference-type");
  assert.equal(t.class, "unknown_reference");
  assert.equal(t.packet.gradeReason, "type_unlisted");
  assert.equal(t.packet.hold, false);
});

test("settlement replay: none-declared is absence, not success", () => {
  const n = BY_ID.get("none-declared-absence");
  assert.equal(n.class, "none_declared_absence");
  assert.equal(n.packet.referenceGrade, "none_declared");
  assert.equal(n.packet.actionable, true);
  assert.equal(n.packet.hold, false);
  assert.equal(n.packet.outcome, "settled");
  assert.equal(n.productionMatch, true);
});

test("settlement replay: disagreement between legacy and typed is published", () => {
  const d = BY_ID.get("legacy-typed-disagreement");
  assert.equal(d.class, "legacy_typed_disagreement");
  assert.equal(d.packet.referenceGrade, "malformed");
  assert.equal(d.packet.gradeReason, "legacy_typed_disagreement");
  assert.equal(d.packet.hold, true);
  assert.ok(d.packet.disagreement);
  assert.equal(d.productionMatch, true);
});

test("settlement replay: malformed envelope fails closed", () => {
  const m = BY_ID.get("malformed-envelope-missing-response");
  assert.equal(m.class, "malformed_envelope");
  assert.equal(m.packet.outcome, "malformed_envelope");
  assert.equal(m.packet.hold, true);
  assert.equal(m.packet.referenceGrade, "unknown");
  assert.equal(m.productionMatch, true);
});

test("settlement replay: report is deterministic and prints payloads by digest only", () => {
  const again = replayRows(clone(INTAKE));
  assert.equal(canonicalJson(again), canonicalJson(REPORT));
  const text = canonicalJson(REPORT);
  for (const row of REPORT.rows) {
    assert.equal("payload" in row, false);
    assert.match(row.payloadSha256, /^[0-9a-f]{64}$/);
  }
  assert.equal(payloadDigest(INTAKE.rows[0].payload), BY_ID.get("typed-settled-eip155").payloadSha256);
});

test("settlement replay: an edited, mislabeled, duplicated or empty intake is refused before any grading", () => {
  const cases = [
    [(v) => { v.source.edited = true; }, /unedited/],
    [(v) => { v.rowsSchema = "other"; }, /rowsSchema/],
    [(v) => { v.packetId = "x402-settlement-reference-v0.2"; }, /packetId/],
    [(v) => { v.rows = []; }, /non-empty array/],
    [(v) => { v.rows[1].rowId = v.rows[0].rowId; }, /duplicate rowId/],
    [(v) => { delete v.rows[0].payload; }, /payload/],
    [(v) => { delete v.rows[0].production.referenceGrade; }, /referenceGrade/],
    [(v) => { delete v.source.capturedFrom; }, /capturedFrom/],
  ];
  for (const [mutate, pattern] of cases) {
    const bad = clone(INTAKE);
    mutate(bad);
    assert.throws(() => replayRows(bad), pattern);
  }
  assert.throws(() => replayRows(null), /not a JSON object/);
});

test("settlement replay: classes map to disciplines and invariants are enforced", () => {
  const baseline = {
    outcome: "settled",
    referenceGrade: "typed",
    gradeReason: "ok",
    checkable: true,
    canonicalRule: "x",
    checkableFields: null,
    actionable: true,
    hold: true,
    disagreement: null,
    nonTerminal: false,
  };
  assert.equal(classifyRow(baseline), "typed_reference");
  assert.equal(rowInvariant(baseline).holds, false);

  const typedOk = { ...baseline, hold: false };
  assert.equal(rowInvariant(typedOk).holds, true);

  const malformedPaid = {
    outcome: "settled",
    referenceGrade: "malformed",
    gradeReason: "x",
    checkable: false,
    canonicalRule: null,
    checkableFields: null,
    actionable: true,
    hold: true,
    disagreement: null,
    nonTerminal: false,
  };
  assert.equal(rowInvariant(malformedPaid).holds, false);

  const unknownHold = {
    outcome: "failed",
    referenceGrade: "unknown",
    gradeReason: "x",
    checkable: false,
    canonicalRule: null,
    checkableFields: null,
    actionable: false,
    hold: true,
    disagreement: null,
    nonTerminal: false,
  };
  assert.equal(rowInvariant(unknownHold).holds, false);

  const noneBad = {
    outcome: "settled",
    referenceGrade: "none_declared",
    gradeReason: "declared_absence",
    checkable: false,
    canonicalRule: null,
    checkableFields: null,
    actionable: false,
    hold: false,
    disagreement: null,
    nonTerminal: false,
  };
  assert.equal(rowInvariant(noneBad).holds, false);

  const disagreement = {
    outcome: "settled",
    referenceGrade: "malformed",
    gradeReason: "legacy_typed_disagreement",
    checkable: false,
    canonicalRule: null,
    checkableFields: null,
    actionable: false,
    hold: true,
    disagreement: { legacy: "a", typed: "b" },
    nonTerminal: false,
  };
  assert.equal(classifyRow(disagreement), "legacy_typed_disagreement");
  assert.equal(rowInvariant(disagreement).holds, true);

  const prod = productionComparison(
    { referenceGrade: "typed", gradeReason: "ok", actionable: true, hold: false, outcome: "settled", nonTerminal: false, disagreement: null },
    { referenceGrade: "malformed" },
  );
  assert.equal(prod.match, false);
  assert.ok(prod.notes.includes("referenceGrade_differs"));
});

test("settlement replay: classes map to disciplines", () => {
  const classToDiscipline = new Map(REPORT.rows.map((r) => [r.class, r.discipline]));
  assert.equal(classToDiscipline.get("typed_reference"), "typed_reference_only_actionable_when_settled");
  assert.equal(classToDiscipline.get("malformed_reference"), "malformed_holds_and_is_not_actionable");
  assert.equal(classToDiscipline.get("unknown_reference"), "unknown_is_not_a_hold_and_not_actionable");
  assert.equal(classToDiscipline.get("none_declared_absence"), "none_declared_is_absence_not_success");
  assert.equal(classToDiscipline.get("malformed_envelope"), "envelope_malformed_fails_closed");
  assert.equal(classToDiscipline.get("legacy_typed_disagreement"), "disagreement_between_legacy_and_typed_is_published");
  for (const [name, counts] of Object.entries(REPORT.summary.byDiscipline)) {
    assert.ok(counts.rows > 0, name);
    assert.equal(counts.rows, counts.matches + counts.disagreements, name);
  }
});
