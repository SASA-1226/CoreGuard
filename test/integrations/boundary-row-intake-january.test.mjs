import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  ISSUE_CODES,
  ISSUE_CODES_APPENDIX,
  PACKET_PATH,
  checkIntakePacket,
  checkRows,
  manifestDigest,
  selfTestSamplePacket,
} from "../../examples/three-way-boundary/row-intake.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.join(HERE, "..", "..");
const CLI = path.join(REPO, "examples", "three-way-boundary", "row-intake.mjs");
const SOURCE = path.join(REPO, "examples", "three-way-boundary", "row-intake.mjs");
const DOC = path.join(REPO, "docs", "BOUNDARY-ROW-INTAKE.md");
const APPENDIX = path.join(REPO, "spec", "boundary-row-intake-issue-codes-v1.json");
const APPENDIX_SHA256 = "eb6b2b337ef2430a49f3b3bde824fc50089370ba03c76fb0df5faa71f45100bc";
const APPENDIX_BYTES = 12743;
const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { cwd: REPO, encoding: "utf8" });
const packet = () => readJson(PACKET_PATH);
const samples = () => structuredClone(packet().sample_rows);
const clone = (v) => structuredClone(v);

test("boundary appendix: published issue code vocabulary matches the gate source, packet and docs", () => {
  const raw = fs.readFileSync(APPENDIX);
  assert.equal(raw.length, APPENDIX_BYTES);
  assert.equal(crypto.createHash("sha256").update(raw).digest("hex"), APPENDIX_SHA256);
  const appendix = readJson(APPENDIX);
  assert.equal(appendix.spec, "CG-BOUNDARY-ROW-INTAKE/1");
  assert.equal(appendix.appendix_id, "CG-BOUNDARY-ROW-INTAKE/1-A");
  assert.equal(appendix.count, 80);
  assert.equal(appendix.codes.length, 80);
  assert.deepEqual(appendix.by_scope, { row: 58, packet: 16, input: 1, self_test: 5 });
  assert.deepEqual(appendix.codes, ISSUE_CODES.map((c) => ({ code: c.code, scope: c.scope, meaning: c.meaning })));
  assert.deepEqual(ISSUE_CODES_APPENDIX.appendix_id, "CG-BOUNDARY-ROW-INTAKE/1-A");

  // Every code emitted by checkRows/checkIntakePacket/selfTestSamplePacket is catalogued.
  const source = fs.readFileSync(SOURCE, "utf8");
  const emitted = new Set();
  for (const m of source.matchAll(/issues\.push\(\s*[`"']([A-Z][A-Z0-9_]+)/g)) emitted.add(m[1]);
  for (const m of source.matchAll(/return \[\s*[`"']([A-Z][A-Z0-9_]+)[`"']\s*\]/g)) emitted.add(m[1]);
  // Two settlement state codes are selected by branch and named literally in the source.
  for (const c of ["SETTLEMENT_ROW_PROVES_DELIVERED", "SETTLEMENT_ROW_PROVES_ACCEPTED"]) {
    assert.ok(source.includes(c), `source must name ${c} literally`);
    emitted.add(c);
  }
  const catalogued = new Set(ISSUE_CODES.map((c) => c.code));
  for (const code of emitted) {
    assert.ok(catalogued.has(code), `source emits ${code} but appendix does not list it`);
  }
  for (const code of catalogued) {
    if (code.startsWith("SELF_TEST_")) continue; // all five self-test codes are literal below
    assert.ok(source.includes(code), `appendix lists ${code} but source does not emit it`);
  }
  for (const code of catalogued) {
    if (code.startsWith("SELF_TEST_")) assert.ok(source.includes(code), `source must emit ${code}`);
  }

  const doc = fs.readFileSync(DOC, "utf8");
  assert.ok(doc.includes("<!-- ISSUE-CODES:START -->"));
  assert.ok(doc.includes("<!-- ISSUE-CODES:END -->"));
  for (const c of ISSUE_CODES) {
    assert.ok(doc.includes(`\`${c.code}\``), `docs must list code ${c.code}`);
    assert.ok(doc.includes(c.meaning), `docs must carry meaning for ${c.code}`);
  }
  assert.ok(doc.includes("boundary-row-intake-issue-codes-v1.json"));

  const text = run(["--codes"]);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").length, 80);
  assert.match(text.stdout, /ANNOTATION_MISSING \[row\]/);
  const json = run(["--codes", "--json"]);
  assert.equal(json.status, 0, json.stderr);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.count, 80);
  assert.equal(parsed.codes.length, 80);
  assert.equal(parsed.appendix.appendix_id, "CG-BOUNDARY-ROW-INTAKE/1-A");
  assert.ok(parsed.boundary.includes("VERIFIED != SAFE"));
});

test("boundary determinism self-test: sample tree_sha256 recomputed from manifest alone on every run", () => {
  const text = run([]);
  assert.equal(text.status, 0, text.stdout + text.stderr);
  assert.match(text.stdout, /self-test: sample packet manifest-only tree_sha256 PASS \(2\/2 rows matched pinned digest, recomputed from manifest alone\)/);

  const json = run(["--json"]);
  assert.equal(json.status, 0, json.stderr);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.self_test.ok, true);
  assert.equal(parsed.self_test.rows_checked, 2);
  assert.equal(parsed.self_test.rows_matched, 2);
  assert.equal(parsed.self_test.recomputed_from_manifest_alone, true);
  assert.deepEqual(parsed.self_test.issues, []);
  for (const check of parsed.self_test.checks) {
    assert.equal(check.ok, true);
    assert.equal(check.digest_ok, true);
    assert.equal(check.files_ok, true);
    assert.equal(check.recomputed_from_manifest_alone, true);
    assert.equal(check.computed_tree_sha256, check.pinned_tree_sha256);
    assert.equal(check.computed_tree_files, check.pinned_tree_files);
  }
  // Independent recomputation from the manifest alone matches the pinned values.
  const pkt = packet();
  for (const row of pkt.sample_rows) {
    const computed = manifestDigest(row.pinned.manifest);
    assert.equal(computed.digest, row.pinned.tree_sha256);
    assert.equal(computed.files, row.pinned.tree_files);
  }

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "cg-row-intake-selftest-"));
  try {
    const rowsPath = path.join(base, "rows.json");
    fs.writeFileSync(rowsPath, JSON.stringify(samples(), null, 2) + "\n", "utf8");
    const external = run(["--rows", rowsPath, "--json"]);
    assert.equal(external.status, 0, external.stdout + external.stderr);
    const ext = JSON.parse(external.stdout);
    assert.equal(ext.source, "external_rows");
    assert.equal(ext.self_test.ok, true, "self-test runs on --rows too");
    assert.equal(ext.self_test.rows_matched, 2);

    // Negative controls: tampered pinned digest / count / missing rows fail by name.
    const badDigest = clone(pkt);
    badDigest.sample_rows[0].pinned.tree_sha256 = "0".repeat(64);
    const digestTest = selfTestSamplePacket(badDigest);
    assert.equal(digestTest.ok, false);
    assert.ok(digestTest.issues.includes("SELF_TEST_SAMPLE_DIGEST_MISMATCH:sample-hedera-shape-settlement-mirror"));

    const badCount = clone(pkt);
    badCount.sample_rows[1].pinned.tree_files = 3;
    const countTest = selfTestSamplePacket(badCount);
    assert.equal(countTest.ok, false);
    assert.ok(countTest.issues.includes("SELF_TEST_SAMPLE_FILES_MISMATCH:sample-hedera-shape-small-order-divergence"));

    assert.deepEqual(selfTestSamplePacket({ sample_rows: [] }).issues, ["SELF_TEST_SAMPLE_ROWS_MISSING"]);
    assert.deepEqual(selfTestSamplePacket(null).issues, ["SELF_TEST_SAMPLE_PACKET_INVALID"]);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("January: boundary-intake-shape-not-truth", () => {
  const json = run(["--json"]);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.issues, []);
  assert.ok(BOUNDARY.includes("No participant code is run and no network call is made"));
  assert.ok(BOUNDARY.includes("VERIFIED != SAFE"));
  assert.ok(BOUNDARY.includes("PASS != SAFE"));
  assert.equal(parsed.boundary, BOUNDARY);
  // The report carries shape, counts and digest self-test only: no truth verdict field.
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "verdict"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.self_test, "verdict"), false);
  assert.deepEqual(Object.keys(parsed.self_test).sort(), [
    "checks",
    "issues",
    "ok",
    "recomputed_from_manifest_alone",
    "rows_checked",
    "rows_matched",
  ]);
  for (const row of parsed.rows) {
    assert.equal(Object.prototype.hasOwnProperty.call(row, "verdict"), false);
    assert.equal(row.sample, true);
    assert.match(row.participant, /illustrative/i);
  }
});

test("January: native-claim-refused", () => {
  const rows = samples();
  const divId = rows[1].id;
  rows[1].native_var1_fixture = true;
  rows[1].evidence_kind = "native_var1_fixture";
  const issues = checkRows(rows);
  assert.ok(issues.includes(`PARTICIPANT_CLAIMS_NATIVE_VAR1:${divId}`), issues.join(","));
  assert.ok(issues.includes(`NON_CORE_GUARD_NATIVE_VAR1_KIND:${divId}`));
  const badAnnotation = samples();
  badAnnotation[1].annotation = "Divergence evidence without the required marker.";
  assert.ok(checkRows(badAnnotation).includes(`ANNOTATION_MISSING_NOT_NATIVE_VAR1:${divId}`));
});

test("January: settlement-proves-settled-only", () => {
  const setId = samples()[0].id;
  const delivered = samples();
  delivered[0].states.delivered = { proven: true, evidence_kind: "delivery_record", evidence_ref: "sample://delivery/1" };
  assert.ok(checkRows(delivered).includes(`SETTLEMENT_ROW_PROVES_DELIVERED:${setId}`));

  const accepted = samples();
  accepted[0].states.accepted = { proven: true, evidence_kind: "acceptance_record", evidence_ref: "sample://acceptance/1" };
  assert.ok(checkRows(accepted).includes(`SETTLEMENT_ROW_PROVES_ACCEPTED:${setId}`));

  const noSettled = samples();
  noSettled[0].states.settled.proven = false;
  const issues = checkRows(noSettled);
  assert.ok(issues.includes(`SETTLEMENT_ROW_SETTLED_NOT_PROVEN:${setId}`));
  assert.ok(issues.includes(`UNPROVEN_STATE_HAS_EVIDENCE:${setId}:settled`));
});

test("January: credit-split", () => {
  const setId = samples()[0].id;
  const combined = samples();
  combined[0].credit = "author and runner together";
  assert.ok(checkRows(combined).includes(`CREDIT_NOT_SPLIT:${setId}`));

  const missingRole = samples();
  delete missingRole[0].credits.crosscheck_runner;
  assert.ok(checkRows(missingRole).includes(`CREDIT_SPLIT_MISSING:${setId}:crosscheck_runner`));

  const missingSource = samples();
  delete missingSource[0].credits.vector_author.source;
  assert.ok(checkRows(missingSource).includes(`CREDIT_FIELD_MISSING:${setId}:vector_author:source`));
});

test("January: recorded-exit-never-pass", () => {
  const divId = samples()[1].id;
  const setId = samples()[0].id;

  const asPass = samples();
  asPass[1].checks[1].summary = "PASS";
  assert.ok(checkRows(asPass).includes(`RECORDED_EXIT_NOT_RECORDED:${divId}:small_order_manifest`));

  const noReason = samples();
  noReason[1].checks[1].reason = " ";
  assert.ok(checkRows(noReason).includes(`RECORDED_EXIT_REASON_MISSING:${divId}:small_order_manifest`));

  const greenOverFailure = samples();
  greenOverFailure[0].checks[0].cases_failed = 1;
  greenOverFailure[0].checks[0].summary = "PASS";
  assert.ok(checkRows(greenOverFailure).includes(`GREEN_SUMMARY_OVER_FAILURE:${setId}:settlement_receipt_check`));
});

test("January: disagreements-published-beside-matches", () => {
  const setId = samples()[0].id;
  const divId = samples()[1].id;

  const missing = samples();
  missing[1].disagreements = [];
  assert.ok(checkRows(missing).includes(`DISAGREEMENT_NOT_PUBLISHED:${divId}`));

  const matchWith = samples();
  matchWith[0].disagreements = [clone(samples()[1].disagreements[0])];
  assert.ok(checkRows(matchWith).includes(`MATCH_ROW_HAS_DISAGREEMENT:${setId}`));

  const unpublished = samples();
  unpublished[1].disagreements[0].published = false;
  assert.ok(checkRows(unpublished).includes(`DISAGREEMENT_UNPUBLISHED:${divId}:sample-small-order-identity-accept`));

  // The two illustrative samples pass intact, with one published disagreement beside one match.
  assert.deepEqual(checkRows(samples()), []);
  assert.deepEqual(checkIntakePacket(packet()), []);
});
