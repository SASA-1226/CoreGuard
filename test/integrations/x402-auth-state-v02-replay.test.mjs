import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { canonicalJson } from "../../packages/x402/auth-state-v02.mjs";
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
} from "../../scripts/replay-auth-state-rows-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const ROWS_PATH = join(REPO, "examples", "x402-auth-state-intake", "synthetic-rows.json");
const INTAKE = JSON.parse(readFileSync(ROWS_PATH, "utf8"));
const REPORT = replayRows(INTAKE);
const BY_ID = new Map(REPORT.rows.map((r) => [r.rowId, r]));
const clone = (v) => JSON.parse(JSON.stringify(v));

test("auth-state replay: synthetic intake replays 11 rows, 10 match, one counterexample is published beside the matches", () => {
  assert.equal(INTAKE.rowsSchema, ROWS_SCHEMA);
  assert.equal(REPORT.schema, REPORT_SCHEMA);
  assert.equal(REPORT.packetId, "x402-auth-state-v0.2");
  assert.equal(REPORT.rows.length, 11);
  assert.equal(REPORT.matches, 10);
  assert.equal(REPORT.disagreements.length, 1);
  assert.equal(REPORT.invariantFailures.length, 0);
  assert.equal(REPORT.summary.matchesPublishedBesideDisagreements, true);
  assert.equal(REPORT.summary.observationWindowSeconds, 60);
  assert.deepEqual(REPORT.disciplines, [...DISCIPLINES]);
  assert.ok(REPLAY_BOUNDARY.includes("VERIFIED != SAFE"));

  const counter = REPORT.disagreements[0];
  assert.equal(counter.rowId, "bare-absence-hedera-at-120s-counterexample");
  assert.equal(counter.packetStatus, 503);
  assert.equal(counter.productionStatus, 402);
  assert.equal(counter.elapsedChainSeconds, 120);
  assert.deepEqual(counter.notes, ["status_differs", "fresh_attempt_flag_differs"]);
  assert.equal(counter.payloadSha256, BY_ID.get(counter.rowId).payloadSha256);
});

test("auth-state replay: bare readable absence never earns 402 at any elapsed time without proven coverage", () => {
  const fresh = BY_ID.get("bare-absence-hedera-fresh-30s");
  assert.equal(fresh.class, "bare_absence_never_earns_not_paid");
  assert.equal(fresh.packet.statusCode, 409);
  assert.equal(fresh.packet.coverageProven, false);
  assert.equal(fresh.packet.freshAttemptAllowed, false);
  assert.equal(fresh.packet.elapsedChainSeconds, 30);

  const at60 = BY_ID.get("bare-absence-hedera-at-60s");
  assert.equal(at60.packet.statusCode, 503);
  assert.equal(at60.packet.state, "observation_pending_hold_stuck");
  assert.equal(at60.packet.freshAttemptAllowed, false);
  assert.equal(at60.packet.elapsedChainSeconds, 60);
  assert.equal(at60.packet.boundaryRow, true);
  assert.equal(at60.productionMatch, true);

  const counter = BY_ID.get("bare-absence-hedera-at-120s-counterexample");
  assert.equal(counter.packet.statusCode, 503);
  assert.equal(counter.packet.freshAttemptAllowed, false);
  assert.equal(counter.packet.invariantRule, "bare_readable_absence_never_earns_402_without_coverage");
  assert.equal(counter.packet.invariantHolds, true);
  assert.equal(counter.productionMatch, false);

  // A read position alone is not coverage: no window, no freshness claim.
  const noWindow = BY_ID.get("read-position-without-window-holds");
  assert.equal(noWindow.packet.coverageProven, false);
  assert.equal(noWindow.packet.statusCode, 409);
  assert.equal(noWindow.packet.freshAttemptAllowed, false);
  assert.deepEqual(noWindow.packet.readPosition, { node: "hedera-mirror-cold-c", at: "2026-01-15T12:01:00Z" });
});

test("auth-state replay: proven coverage and the canceled event earn 402 exactly at 60s and hold at 59s", () => {
  const covered60 = BY_ID.get("covered-absence-at-60s");
  assert.equal(covered60.class, "coverage_with_read_position_earns");
  assert.equal(covered60.packet.statusCode, 402);
  assert.equal(covered60.packet.elapsedChainSeconds, 60);
  assert.equal(covered60.packet.coverageProven, true);
  assert.equal(covered60.packet.freshAttemptAllowed, true);
  assert.equal(covered60.packet.boundaryRow, true);
  assert.equal(covered60.productionMatch, true);

  const covered59 = BY_ID.get("covered-absence-at-59s");
  assert.equal(covered59.class, "coverage_with_read_position_holds");
  assert.equal(covered59.packet.statusCode, 409);
  assert.equal(covered59.packet.elapsedChainSeconds, 59);
  assert.equal(covered59.packet.coverageProven, true);
  assert.equal(covered59.packet.freshAttemptAllowed, false);
  assert.equal(covered59.packet.boundaryRow, true);
  assert.equal(covered59.productionMatch, true);

  const canceled60 = BY_ID.get("canceled-event-at-60s");
  assert.equal(canceled60.class, "canceled_event_crossing_earns");
  assert.equal(canceled60.packet.statusCode, 402);
  assert.equal(canceled60.packet.freshAttemptAllowed, true);
  assert.equal(canceled60.packet.elapsedChainSeconds, 60);
  assert.equal(canceled60.productionMatch, true);

  const canceled59 = BY_ID.get("canceled-event-at-59s");
  assert.equal(canceled59.class, "canceled_event_inside_window_holds");
  assert.equal(canceled59.packet.statusCode, 409);
  assert.equal(canceled59.packet.freshAttemptAllowed, false);
  assert.equal(canceled59.packet.elapsedChainSeconds, 59);
  assert.equal(canceled59.productionMatch, true);

  assert.deepEqual(
    [...REPORT.boundaryRows].sort(),
    ["bare-absence-hedera-at-60s", "canceled-event-at-59s", "canceled-event-at-60s", "covered-absence-at-59s", "covered-absence-at-60s"].sort(),
  );
});

test("auth-state replay: malformed coverage fails closed and production must not answer 2xx", () => {
  const malformed = BY_ID.get("malformed-coverage-read-position-after-decision");
  assert.equal(malformed.class, "malformed_coverage_fails_closed");
  assert.equal(malformed.packet.statusCode, null);
  assert.equal(malformed.packet.verdict, "invalid_evidence");
  assert.equal(malformed.packet.reason, "invalid_read_position");
  assert.equal(malformed.packet.freshAttemptAllowed, false);
  assert.equal(malformed.production.httpStatus, 500);
  assert.equal(malformed.productionMatch, true);
  assert.deepEqual(malformed.comparisonNotes, ["fail_closed_refusal_status"]);

  const answered2xx = productionComparison(
    { statusCode: null, headers: {}, freshAttemptAllowed: false, canStillBePaid: false },
    { httpStatus: 402 },
  );
  assert.equal(answered2xx.match, false);
  assert.deepEqual(answered2xx.notes, ["production_answered_402_on_invalid_evidence"]);

  const answered200 = productionComparison(
    { statusCode: null, headers: {}, freshAttemptAllowed: false, canStillBePaid: false },
    { httpStatus: 200 },
  );
  assert.equal(answered200.match, false);
  assert.deepEqual(answered200.notes, ["production_not_fail_closed_on_invalid_evidence"]);

  const updated = clone(INTAKE);
  updated.rows.find((r) => r.rowId === "malformed-coverage-read-position-after-decision").production.httpStatus = 200;
  const report = replayRows(updated);
  assert.equal(report.disagreements.length, 2);
  assert.ok(report.disagreements.some((d) => d.rowId === "malformed-coverage-read-position-after-decision"));
});

test("auth-state replay: report is deterministic, prints payloads by digest only and never echoes a sentinel field", () => {
  const again = replayRows(clone(INTAKE));
  assert.equal(canonicalJson(again), canonicalJson(REPORT));
  const text = canonicalJson(REPORT);
  assert.ok(!text.includes("SENTINEL_ROW_INTAKE_DO_NOT_ECHO_7f3a"));
  assert.ok(!text.includes("0.0.4471@"));
  for (const row of REPORT.rows) {
    assert.equal("payload" in row, false);
    assert.match(row.payloadSha256, /^[0-9a-f]{64}$/);
  }
  assert.equal(payloadDigest(INTAKE.rows[0].payload), BY_ID.get("bare-absence-hedera-fresh-30s").payloadSha256);
});

test("auth-state replay: an edited, mislabeled, duplicated or empty intake is refused before any grading", () => {
  const cases = [
    [(v) => { v.source.edited = true; }, /unedited/],
    [(v) => { v.rowsSchema = "other"; }, /rowsSchema/],
    [(v) => { v.packetId = "x402-auth-state-v0.1"; }, /packetId/],
    [(v) => { v.rows = []; }, /non-empty array/],
    [(v) => { v.rows[1].rowId = v.rows[0].rowId; }, /duplicate rowId/],
    [(v) => { delete v.rows[0].payload; }, /payload/],
    [(v) => { delete v.rows[0].production.httpStatus; }, /httpStatus/],
    [(v) => { delete v.source.capturedFrom; }, /capturedFrom/],
  ];
  for (const [mutate, pattern] of cases) {
    const bad = clone(INTAKE);
    mutate(bad);
    assert.throws(() => replayRows(bad), pattern);
  }
  assert.throws(() => replayRows(null), /not a JSON object/);
});

test("auth-state replay: classes map to the five named disciplines and every packet invariant is enforced", () => {
  const classToDiscipline = new Map(REPORT.rows.map((r) => [r.class, r.discipline]));
  assert.equal(classToDiscipline.get("bare_absence_never_earns_not_paid"), "bare_absence_never_earns_not_paid");
  assert.equal(classToDiscipline.get("coverage_with_read_position_earns"), "coverage_with_read_position_or_hold");
  assert.equal(classToDiscipline.get("coverage_with_read_position_holds"), "coverage_with_read_position_or_hold");
  assert.equal(classToDiscipline.get("canceled_event_crossing_earns"), "canceled_event_crossing_earns");
  assert.equal(classToDiscipline.get("canceled_event_inside_window_holds"), "canceled_event_crossing_earns");
  assert.equal(classToDiscipline.get("malformed_coverage_fails_closed"), "malformed_coverage_fails_closed");
  for (const [name, counts] of Object.entries(REPORT.summary.byDiscipline)) {
    assert.ok(counts.rows > 0, name);
    assert.equal(counts.rows, counts.matches + counts.disagreements, name);
  }

  const baseline = {
    verdict: "observation_pending_hold",
    statusCode: 402,
    eventSeen: "none",
    eventReadable: true,
    coverageProven: false,
    elapsedChainSeconds: 61,
    freshAttemptAllowed: true,
    canStillBePaid: false,
  };
  assert.equal(classifyRow(baseline), "bare_absence_never_earns_not_paid");
  assert.equal(rowInvariant(baseline).holds, false);

  const bareHoldAt30 = {
    ...baseline,
    statusCode: 409,
    elapsedChainSeconds: 30,
    freshAttemptAllowed: false,
  };
  assert.equal(rowInvariant(bareHoldAt30).holds, true);

  // Elapsed time alone never redeems a bare-absence 402: the rule is coverage, not the clock.
  const bare402At30 = { ...baseline, elapsedChainSeconds: 30 };
  assert.equal(rowInvariant(bare402At30).holds, false);

  const malformedPaid = {
    verdict: "invalid_evidence",
    statusCode: 200,
    eventSeen: null,
    eventReadable: null,
    coverageProven: false,
    elapsedChainSeconds: null,
    freshAttemptAllowed: false,
    canStillBePaid: false,
  };
  assert.equal(rowInvariant(malformedPaid).holds, false);

  const canceledInside = {
    verdict: "observation_pending_hold",
    statusCode: 409,
    eventSeen: "AuthorizationCanceled",
    eventReadable: true,
    coverageProven: false,
    elapsedChainSeconds: 0,
    freshAttemptAllowed: false,
    canStillBePaid: false,
  };
  assert.equal(rowInvariant(canceledInside).holds, true);
  assert.equal(rowInvariant({ ...canceledInside, elapsedChainSeconds: 59 }).holds, true);
  assert.equal(classifyRow({ ...canceledInside, statusCode: 402 }), "canceled_event_crossing_earns");
  assert.equal(rowInvariant({ ...canceledInside, statusCode: 402, elapsedChainSeconds: 60 }).holds, false);
});
