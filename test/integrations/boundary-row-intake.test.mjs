import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  INTAKE_SPEC,
  LAYERS,
  EVIDENCE_KINDS,
  PACKET_PATH,
  PACKET_REL,
  STATE_KEYS,
  checkIntakePacket,
  checkRows,
  manifestDigest,
  summarize,
} from "../../examples/three-way-boundary/row-intake.mjs";
import { treeDigest as correctoverTreeDigest } from "../../examples/three-way-boundary/correctover-vectors.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.join(HERE, "..", "..");
const CLI = path.join(REPO, "examples", "three-way-boundary", "row-intake.mjs");
const DOC = path.join(REPO, "docs", "BOUNDARY-ROW-INTAKE.md");
const MATRIX_DOC = path.join(REPO, "docs", "THREE-WAY-BOUNDARY-MATRIX.md");
const PACKET_BYTES = 10113;
const PACKET_SHA256 = "dbfee1406d7f20d1b1ba29857141228b7488ec8058246204f4248a3fb08cc1df";
const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { cwd: REPO, encoding: "utf8" });
const packet = () => readJson(PACKET_PATH);
const samples = () => structuredClone(packet().sample_rows);
const clone = (v) => structuredClone(v);

test("row intake packet: illustrative sample rows pass with frozen bytes and exact counts", () => {
  const raw = fs.readFileSync(PACKET_PATH);
  assert.equal(raw.length, PACKET_BYTES);
  assert.equal(crypto.createHash("sha256").update(raw).digest("hex"), PACKET_SHA256);
  const pkt = packet();
  assert.deepEqual(checkIntakePacket(pkt), []);
  assert.equal(pkt.spec, INTAKE_SPEC);
  assert.equal(pkt.spec, "CG-BOUNDARY-ROW-INTAKE/1");
  assert.ok(pkt.source_thread.includes("agentic-commerce-protocol#329 comment 8095329132"));
  assert.deepEqual(pkt.allowed_layers, [...LAYERS]);
  assert.deepEqual(pkt.allowed_evidence_kinds, [...EVIDENCE_KINDS]);
  assert.deepEqual(pkt.state_keys, [...STATE_KEYS]);
  assert.ok(pkt.rules.some((r) => /native VAR\/1 fixture status is reserved to CoreGuard/i.test(r)));
  assert.ok(pkt.rules.some((r) => /recorded non-zero exit/i.test(r)));
  assert.ok(pkt.rules.some((r) => /settled, delivered and accepted are separate states/i.test(r)));
  assert.ok(pkt.samples_note.includes("not VoiceScapee's January rows"));
  assert.equal(pkt.sample_rows.length, 2);
  for (const row of pkt.sample_rows) {
    assert.equal(row.sample, true);
    assert.match(row.participant, /illustrative/i);
    assert.equal(row.native_var1_fixture, false);
    assert.equal(row.credits.vector_author.name.length > 0, true);
    assert.equal(row.credits.crosscheck_runner.name.length > 0, true);
    assert.notEqual(row.credits.vector_author.name, row.credits.crosscheck_runner.name);
  }
  const counts = summarize(pkt.sample_rows);
  assert.deepEqual(counts, {
    rows: 2,
    by_layer: { rail_settlement_observation: 1, offline_signature_integrity: 1 },
    by_evidence_kind: { native_settlement_receipt_evidence: 1, verifier_divergence_evidence: 1 },
    native_var1_rows: [],
    native_var1_rows_outside_coreguard: 0,
    settlement_receipt_rows: 1,
    divergence_rows: 1,
    matches: 1,
    divergence_observed_rows: 1,
    disagreements_published: 1,
    recorded_exits: 1,
    proven_states: { settled: 1, delivered: 0, accepted: 0 },
  });

  const text = run([]);
  assert.equal(text.status, 0, text.stdout + text.stderr);
  assert.match(text.stdout, /^BOUNDARY-ROW-INTAKE: PASS/);
  assert.match(text.stdout, /rows: 2 \(layers: rail_settlement_observation=1, offline_signature_integrity=1\)/);
  assert.match(text.stdout, /states proven: settled=1, delivered=0, accepted=0/);
  assert.match(text.stdout, /matches: 1, divergence rows: 1, published disagreements: 1, recorded non-zero exits: 1/);
  assert.match(text.stdout, /illustrative sample rows only \(not participant data\)/);
  const json = run(["--json"]);
  assert.equal(json.status, 0, json.stdout + json.stderr);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.spec, INTAKE_SPEC);
  assert.equal(parsed.source, PACKET_REL);
  assert.equal(parsed.sample_rows, true);
  assert.deepEqual(parsed.issues, []);
  assert.deepEqual(parsed.counts, counts);
  assert.equal(parsed.rows.length, 2);
  assert.equal(parsed.rows[0].proven_states[0], "settled");
  assert.equal(parsed.rows[1].checks[1].summary, "RECORDED");
  assert.equal(parsed.boundary, BOUNDARY);

  const badSpec = clone(pkt);
  badSpec.spec = "CG-OTHER/1";
  assert.ok(checkIntakePacket(badSpec).includes("PACKET_SPEC_MISMATCH"));
  const badSource = clone(pkt);
  badSource.source_thread = "agentic-commerce-protocol#329";
  assert.ok(checkIntakePacket(badSource).includes("PACKET_SOURCE_MISSING"));
  const unlabelled = clone(pkt);
  unlabelled.sample_rows[0].sample = false;
  assert.ok(checkIntakePacket(unlabelled).includes("SAMPLE_ROW_NOT_LABELLED:sample-hedera-shape-settlement-mirror"));
  const realName = clone(pkt);
  realName.sample_rows[0].participant = "Hedera";
  assert.ok(checkIntakePacket(realName).includes("SAMPLE_PARTICIPANT_NOT_ILLUSTRATIVE:sample-hedera-shape-settlement-mirror"));
  const noRule = clone(pkt);
  noRule.rules = noRule.rules.filter((r) => !/recorded non-zero exit/i.test(r));
  assert.ok(checkIntakePacket(noRule).includes("PACKET_RULE_RECORDED_EXIT_MISSING"));
});

test("row intake CLI: --rows accepts external rows, bad inputs exit 2, docs carry the lane", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "cg-row-intake-"));
  try {
    const rows = samples();
    const arrayPath = path.join(base, "rows-array.json");
    fs.writeFileSync(arrayPath, JSON.stringify(rows, null, 2) + "\n", "utf8");
    const arrayRun = run(["--rows", arrayPath, "--json"]);
    assert.equal(arrayRun.status, 0, arrayRun.stdout + arrayRun.stderr);
    const parsed = JSON.parse(arrayRun.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.source, "external_rows");
    assert.equal(parsed.sample_rows, null);
    assert.equal(parsed.counts.rows, 2);

    const objectPath = path.join(base, "rows-object.json");
    fs.writeFileSync(objectPath, JSON.stringify({ rows }, null, 2) + "\n", "utf8");
    assert.equal(run(["--rows", objectPath]).status, 0);

    const badRowsPath = path.join(base, "bad-rows.json");
    const broken = rows;
    broken[1].outcome = "match";
    fs.writeFileSync(badRowsPath, JSON.stringify(broken, null, 2) + "\n", "utf8");
    const brokenRun = run(["--rows", badRowsPath]);
    assert.equal(brokenRun.status, 1);
    assert.match(brokenRun.stdout, /MATCH_ROW_HAS_DISAGREEMENT:sample-hedera-shape-small-order-divergence/);

    const notRows = path.join(base, "not-rows.json");
    fs.writeFileSync(notRows, JSON.stringify({ hello: "world" }) + "\n", "utf8");
    assert.equal(run(["--rows", notRows]).status, 2);
    assert.equal(run(["--rows", path.join(base, "missing.json")]).status, 2);
    assert.equal(run(["--bogus"]).status, 2);
    assert.equal(run(["--rows"]).status, 2);

    const doc = fs.readFileSync(DOC, "utf8");
    assert.ok(doc.includes(PACKET_REL));
    assert.ok(doc.includes("CG-BOUNDARY-ROW-INTAKE/1"));
    assert.ok(doc.includes("node examples/three-way-boundary/row-intake.mjs"));
    assert.ok(doc.includes("--rows"));
    assert.ok(doc.includes("illustrative"));
    assert.ok(doc.includes("not participant data"));
    assert.ok(doc.includes("settled, delivered and accepted are separate states"));
    assert.ok(doc.includes("recorded non-zero exit"));
    assert.ok(doc.includes("vector_author"));
    assert.ok(doc.includes("crosscheck_runner"));
    const matrix = fs.readFileSync(MATRIX_DOC, "utf8");
    assert.ok(matrix.includes("Incoming boundary rows"));
    assert.ok(matrix.includes("spec/boundary-row-intake-v0.1.json"));
    assert.ok(matrix.includes("node examples/three-way-boundary/row-intake.mjs"));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("annotation boundary: native VAR/1 status is CoreGuard-only and every overclaim fails by name", () => {
  const rows = samples();
  const divId = "sample-hedera-shape-small-order-divergence";
  const setlId = "sample-hedera-shape-settlement-mirror";

  const claimKind = clone(rows);
  claimKind[1].native_var1_fixture = true;
  claimKind[1].evidence_kind = "native_var1_fixture";
  const claimIssues = checkRows(claimKind);
  assert.ok(claimIssues.includes(`PARTICIPANT_CLAIMS_NATIVE_VAR1:${divId}`), claimIssues.join(","));
  assert.ok(claimIssues.includes(`NON_CORE_GUARD_NATIVE_VAR1_KIND:${divId}`), claimIssues.join(","));

  const claimFlagOnly = clone(rows);
  claimFlagOnly[1].native_var1_fixture = true;
  const flagIssues = checkRows(claimFlagOnly);
  assert.ok(flagIssues.includes(`PARTICIPANT_CLAIMS_NATIVE_VAR1:${divId}`));
  assert.ok(flagIssues.includes(`EVIDENCE_KIND_NATIVE_MISMATCH:${divId}`));

  const nativeOfflineLayer = clone(rows);
  nativeOfflineLayer[0].native_var1_fixture = true;
  nativeOfflineLayer[0].evidence_kind = "native_var1_fixture";
  nativeOfflineLayer[0].layer = "rail_settlement_observation";
  const layerIssues = checkRows(nativeOfflineLayer);
  assert.ok(layerIssues.includes(`PARTICIPANT_CLAIMS_NATIVE_VAR1:${setlId}`));
  assert.ok(layerIssues.includes(`NATIVE_LAYER_INVALID:${setlId}`));

  const badAnnotation = clone(rows);
  badAnnotation[1].annotation = "Divergence evidence for the three-way boundary tests.";
  assert.ok(checkRows(badAnnotation).includes(`ANNOTATION_MISSING_NOT_NATIVE_VAR1:${divId}`));

  const noHosted = clone(rows);
  noHosted[0].does_not_cover = noHosted[0].does_not_cover.filter((s) => !/hosted gate/i.test(s));
  assert.ok(checkRows(noHosted).includes(`DOES_NOT_COVER_TOKEN_MISSING:${setlId}:hosted_gate`));
  const noDelivery = clone(rows);
  noDelivery[0].does_not_cover = noDelivery[0].does_not_cover.filter((s) => !/delivery/i.test(s));
  assert.ok(checkRows(noDelivery).includes(`DOES_NOT_COVER_TOKEN_MISSING:${setlId}:delivery`));
  const emptyCover = clone(rows);
  emptyCover[0].does_not_cover = [];
  assert.ok(checkRows(emptyCover).includes(`DOES_NOT_COVER_MISSING:${setlId}`));

  const settlementOnOffline = clone(rows);
  settlementOnOffline[0].layer = "offline_signature_integrity";
  const setlIssues = checkRows(settlementOnOffline);
  assert.ok(setlIssues.includes(`SETTLEMENT_ROW_LAYER_INVALID:${setlId}`));

  const divergenceOnRail = clone(rows);
  divergenceOnRail[1].layer = "rail_settlement_observation";
  const divIssues = checkRows(divergenceOnRail);
  assert.ok(divIssues.includes(`DIVERGENCE_ROW_LAYER_INVALID:${divId}`));
  assert.ok(divIssues.includes(`RAIL_LAYER_EVIDENCE_KIND_INVALID:${divId}`));

  const cgNative = clone(rows);
  cgNative[1].id = "cg-sample-native";
  cgNative[1].participant = "coreguard";
  cgNative[1].layer = "offline_signature_integrity";
  cgNative[1].evidence_kind = "native_var1_fixture";
  cgNative[1].native_var1_fixture = true;
  cgNative[1].annotation = "CoreGuard native VAR/1 fixture sample.";
  assert.deepEqual(checkRows([cgNative[1]]), []);
});

test("state separation: settled, delivered and accepted are separate columns with evidence rules", () => {
  const setId = "sample-hedera-shape-settlement-mirror";
  const divId = "sample-hedera-shape-small-order-divergence";

  const unprovenWithEvidence = samples();
  unprovenWithEvidence[0].states.settled.proven = false;
  const unprovenIssues = checkRows(unprovenWithEvidence);
  assert.ok(unprovenIssues.includes(`UNPROVEN_STATE_HAS_EVIDENCE:${setId}:settled`), unprovenIssues.join(","));
  assert.ok(unprovenIssues.includes(`SETTLEMENT_ROW_SETTLED_NOT_PROVEN:${setId}`));

  const provenWithoutEvidence = samples();
  provenWithoutEvidence[0].states.delivered = { proven: true, evidence_kind: null, evidence_ref: null };
  assert.ok(checkRows(provenWithoutEvidence).includes(`PROVEN_STATE_WITHOUT_EVIDENCE:${setId}:delivered`));

  const provesDelivered = samples();
  provesDelivered[0].states.delivered = { proven: true, evidence_kind: "delivery_record", evidence_ref: "sample://delivery/1" };
  assert.ok(checkRows(provesDelivered).includes(`SETTLEMENT_ROW_PROVES_DELIVERED:${setId}`));

  const provesAccepted = samples();
  provesAccepted[0].states.accepted = { proven: true, evidence_kind: "acceptance_record", evidence_ref: "sample://acceptance/1" };
  assert.ok(checkRows(provesAccepted).includes(`SETTLEMENT_ROW_PROVES_ACCEPTED:${setId}`));

  const divergenceProves = samples();
  divergenceProves[1].states.settled = { proven: true, evidence_kind: "mirror_record", evidence_ref: "sample://mirror/1" };
  const divIssues = checkRows(divergenceProves);
  assert.ok(divIssues.includes(`DIVERGENCE_ROW_PROVES_STATE:${divId}:settled`));

  const noSeparation = samples();
  noSeparation[0].state_separation = "the states are different";
  assert.ok(checkRows(noSeparation).includes(`STATE_SEPARATION_MISSING:${setId}`));
  const noReadGuard = samples();
  noReadGuard[0].state_separation = "settled, delivered and accepted are separate states.";
  assert.ok(checkRows(noReadGuard).includes(`STATE_SEPARATION_MISSING:${setId}`));

  const missingState = samples();
  delete missingState[0].states.delivered;
  missingState[0].states.proven = true;
  const missingIssues = checkRows(missingState);
  assert.ok(missingIssues.includes(`STATE_MISSING:${setId}:delivered`));
  assert.ok(missingIssues.includes(`STATE_UNKNOWN:${setId}:proven`));

  const badProven = samples();
  badProven[0].states.settled.proven = "yes";
  assert.ok(checkRows(badProven).includes(`STATE_PROVEN_INVALID:${setId}:settled`));
});

test("pinned digest and credits: recompute from the manifest alone, split credits required", () => {
  const entries = [
    { path: "b.json", sha256: crypto.createHash("sha256").update("b").digest("hex") },
    { path: "a.json", sha256: crypto.createHash("sha256").update("a").digest("hex") },
  ];
  const forward = manifestDigest(entries);
  const reverse = manifestDigest([...entries].reverse());
  assert.equal(forward.digest, reverse.digest);
  assert.deepEqual(forward.filePaths, ["a.json", "b.json"]);
  const credit = correctoverTreeDigest([{ path: "b.json", bytes: Buffer.from("b") }, { path: "a.json", bytes: Buffer.from("a") }]);
  assert.equal(forward.digest, credit.digest);
  assert.equal(forward.files, credit.files);

  const setId = "sample-hedera-shape-settlement-mirror";
  const digestDrift = samples();
  digestDrift[0].pinned.tree_sha256 = "0".repeat(64);
  assert.ok(checkRows(digestDrift).includes(`ROW_TREE_DIGEST_MISMATCH:${setId}`));

  const manifestTamper = samples();
  manifestTamper[0].pinned.manifest[0].sha256 = "1".repeat(64);
  assert.ok(checkRows(manifestTamper).includes(`ROW_TREE_DIGEST_MISMATCH:${setId}`));

  const countDrift = samples();
  countDrift[0].pinned.tree_files = 3;
  assert.ok(checkRows(countDrift).includes(`MANIFEST_COUNT_MISMATCH:${setId}`));

  const badCommit = samples();
  badCommit[0].pinned.commit = "abc123";
  assert.ok(checkRows(badCommit).includes(`PIN_COMMIT_INVALID:${setId}`));

  const noManifest = samples();
  noManifest[0].pinned.manifest = [];
  assert.ok(checkRows(noManifest).includes(`MANIFEST_MISSING:${setId}`));

  const duplicatePath = samples();
  duplicatePath[0].pinned.manifest[1].path = duplicatePath[0].pinned.manifest[0].path;
  assert.ok(checkRows(duplicatePath).includes(`MANIFEST_DUPLICATE_PATH:${setId}:${duplicatePath[0].pinned.manifest[0].path}`));

  const combinedCredit = samples();
  combinedCredit[0].credit = "author and runner together";
  assert.ok(checkRows(combinedCredit).includes(`CREDIT_NOT_SPLIT:${setId}`));

  const noRunner = samples();
  delete noRunner[0].credits.crosscheck_runner;
  assert.ok(checkRows(noRunner).includes(`CREDIT_SPLIT_MISSING:${setId}:crosscheck_runner`));

  const noSource = samples();
  delete noSource[0].credits.vector_author.source;
  assert.ok(checkRows(noSource).includes(`CREDIT_FIELD_MISSING:${setId}:vector_author:source`));

  const noReplay = samples();
  noReplay[0].replay = "";
  assert.ok(checkRows(noReplay).includes(`REPLAY_MISSING:${setId}`));

  const duplicateId = samples();
  duplicateId[1].id = duplicateId[0].id;
  assert.ok(checkRows(duplicateId).includes(`DUPLICATE_ROW_ID:${setId}`));
  const badFeeds = samples();
  badFeeds[0].feeds = "gate_decision";
  assert.ok(checkRows(badFeeds).includes(`ROW_FEEDS_MISMATCH:${setId}`));
  const badLayer = samples();
  badLayer[1].layer = "gate_decision";
  assert.ok(checkRows(badLayer).includes(`ROW_LAYER_INVALID:sample-hedera-shape-small-order-divergence`));
});

test("recorded exits and published disagreements: no green summary over a failure or a recorded exit", () => {
  const setId = "sample-hedera-shape-settlement-mirror";
  const divId = "sample-hedera-shape-small-order-divergence";

  const recordedAsPass = samples();
  recordedAsPass[1].checks[1].summary = "PASS";
  assert.ok(checkRows(recordedAsPass).includes(`RECORDED_EXIT_NOT_RECORDED:${divId}:small_order_manifest`));

  const recordedNoReason = samples();
  recordedNoReason[1].checks[1].reason = "  ";
  assert.ok(checkRows(recordedNoReason).includes(`RECORDED_EXIT_REASON_MISSING:${divId}:small_order_manifest`));

  const exitMismatch = samples();
  exitMismatch[1].checks[1].exit_code = 2;
  const mismatchIssues = checkRows(exitMismatch);
  assert.ok(mismatchIssues.includes(`CHECK_EXIT_MISMATCH:${divId}:small_order_manifest`));
  assert.ok(mismatchIssues.includes(`CHECK_SUMMARY_INVALID:${divId}:small_order_manifest`));

  const greenOverFailure = samples();
  greenOverFailure[0].checks[0].cases_failed = 1;
  greenOverFailure[0].checks[0].summary = "PASS";
  assert.ok(checkRows(greenOverFailure).includes(`GREEN_SUMMARY_OVER_FAILURE:${setId}:settlement_receipt_check`));

  const failOnPass = samples();
  failOnPass[0].checks[0].summary = "FAIL";
  assert.ok(checkRows(failOnPass).includes(`CHECK_SUMMARY_INVALID:${setId}:settlement_receipt_check`));

  const missingChecks = samples();
  missingChecks[0].checks = [];
  assert.ok(checkRows(missingChecks).includes(`CHECKS_MISSING:${setId}`));

  const noDisagreement = samples();
  noDisagreement[1].disagreements = [];
  assert.ok(checkRows(noDisagreement).includes(`DISAGREEMENT_NOT_PUBLISHED:${divId}`));

  const matchWithDisagreement = samples();
  matchWithDisagreement[0].disagreements = [clone(samples()[1].disagreements[0])];
  assert.ok(checkRows(matchWithDisagreement).includes(`MATCH_ROW_HAS_DISAGREEMENT:${setId}`));

  const unpublished = samples();
  unpublished[1].disagreements[0].published = false;
  assert.ok(checkRows(unpublished).includes(`DISAGREEMENT_UNPUBLISHED:${divId}:sample-small-order-identity-accept`));

  const notADifference = samples();
  notADifference[1].disagreements[0].observed = "FAIL";
  assert.ok(checkRows(notADifference).includes(`DISAGREEMENT_NOT_A_DIFFERENCE:${divId}:sample-small-order-identity-accept`));

  const sameVerifier = samples();
  sameVerifier[1].disagreements[0].verifier_b = sameVerifier[1].disagreements[0].verifier_a;
  assert.ok(checkRows(sameVerifier).includes(`DISAGREEMENT_VERIFIERS_NOT_DISTINCT:${divId}:sample-small-order-identity-accept`));
});
