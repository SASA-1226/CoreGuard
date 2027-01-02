import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

import {
  SPEC,
  PROFILE,
  AUDIT_SCHEMA,
  BOUNDARY,
  FROZEN_AUTH_STATE,
  PINNED,
  PROTECTED_SURFACES,
  PROTECTED_BLOBS,
  CONTROLLED_BLOBS,
  auditRepinVocabularyEvidence,
  classifyChangedPath,
  canonicalJson,
} from "../../packages/x402/repin-vocab-audit.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "..", "..");
const EVIDENCE_PATH = join(
  REPO,
  "examples",
  "x402-issue-4293",
  "repin-audit",
  "evidence-df10aec-to-c47dd8f.json",
);
const PRIOR_EVIDENCE_PATH = join(
  REPO,
  "examples",
  "x402-issue-4293",
  "repin-audit",
  "evidence-3f64f48-to-df10aec.json",
);
const PACKET_PATH = join(REPO, "spec", "x402-auth-state-v0.2.json");
const MODULE_PATH = join(REPO, "packages", "x402", "repin-vocab-audit.mjs");

function loadEvidence() {
  return JSON.parse(readFileSync(EVIDENCE_PATH, "utf8"));
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function realAudit() {
  return auditRepinVocabularyEvidence(loadEvidence());
}

function patchEntry(evidence, move, path) {
  return evidence.controlledPatches.find((entry) => entry.move === move && entry.path === path);
}

test("frozen packet, schema and protected/controlled blob pins match committed files", () => {
  const evidence = loadEvidence();
  assert.equal(evidence.auditSchema, AUDIT_SCHEMA);
  assert.equal(evidence.repository, "a32116150-ctrl/verify402");
  assert.equal(evidence.frozenPacket.packetId, FROZEN_AUTH_STATE.packetId);
  assert.equal(evidence.frozenPacket.packetSha256, FROZEN_AUTH_STATE.packetSha256);
  assert.equal(evidence.frozenPacket.packetBytes, FROZEN_AUTH_STATE.packetBytes);
  assert.equal(sha256File(PACKET_PATH), FROZEN_AUTH_STATE.packetSha256);
  assert.equal(readFileSync(PACKET_PATH).length, FROZEN_AUTH_STATE.packetBytes);
  assert.equal(evidence.protectedSurfaces.length, PROTECTED_SURFACES.length);
  assert.equal(Object.keys(PROTECTED_BLOBS).length, 18);
  assert.equal(Object.keys(CONTROLLED_BLOBS).length, 6);
  assert.deepEqual(
    evidence.protectedSurfaces.map((entry) => entry.path).sort(),
    [...PROTECTED_SURFACES].sort(),
  );
  assert.equal(evidence.priorMove.evidenceSha256, sha256File(PRIOR_EVIDENCE_PATH));
  assert.throws(() => auditRepinVocabularyEvidence({}), /auditSchema/);
  assert.throws(() => auditRepinVocabularyEvidence({ auditSchema: AUDIT_SCHEMA }), /repository/);
});

test("real df10aec -> c47dd8f audit holds both pins, categories and exact notice file list", () => {
  const r = realAudit();
  assert.equal(r.profile, PROFILE);
  assert.equal(r.spec, SPEC);
  assert.equal(r.boundary, BOUNDARY);
  assert.equal(r.claimHolds, true);
  assert.deepEqual(r.invariantFailures, []);
  assert.equal(r.pins.productionBefore, PINNED.productionBefore);
  assert.equal(r.pins.productionAfter, PINNED.head);
  assert.equal(r.pins.testBefore, PINNED.testBefore);
  assert.equal(r.pins.testAfter, PINNED.head);
  assert.equal(r.pins.productionMoved, true);
  assert.equal(r.pins.testMoved, true);
  assert.equal(r.pins.namedSeparately, true);
  assert.equal(r.pins.bothOnPinnedHead, true);
  assert.equal(r.pins.pinSplitHolds, true);
  assert.equal(r.moves.production.commitCount, 2);
  assert.equal(r.moves.production.aheadBy, 2);
  assert.equal(r.moves.production.changedFileCount, 16);
  assert.equal(r.moves.production.diffBytes, PINNED.productionDiffBytes);
  assert.equal(r.moves.production.diffSha256, PINNED.productionDiffSha256);
  assert.deepEqual(r.moves.production.byCategory, {
    answers_and_descriptions: 6,
    website_ui: 4,
    documentation: 1,
    version_metadata: 0,
    free_read_only_example: 0,
    tests: 5,
    shared_route_file_restricted_additions: 0,
    terms_surface: 0,
  });
  assert.equal(r.moves.test.commitCount, 6);
  assert.equal(r.moves.test.aheadBy, 6);
  assert.equal(r.moves.test.changedFileCount, 35);
  assert.equal(r.moves.test.diffBytes, PINNED.testDiffBytes);
  assert.equal(r.moves.test.diffSha256, PINNED.testDiffSha256);
  assert.deepEqual(r.moves.test.byCategory, {
    answers_and_descriptions: 6,
    website_ui: 10,
    documentation: 5,
    version_metadata: 6,
    free_read_only_example: 1,
    tests: 6,
    shared_route_file_restricted_additions: 1,
    terms_surface: 0,
  });
  assert.equal(r.moves.production.termsChanged, false);
  assert.equal(r.moves.test.termsChanged, false);
  assert.equal(r.noticeScope.listedFileCount, 16);
  assert.equal(r.noticeScope.listedFilesMatchProductionDiff, true);
  assert.equal(r.noticeScope.testRangeIncludesPriorMove, true);
  assert.deepEqual(r.noticeScope.categoriesBesidePin.production, r.moves.production.byCategory);
  assert.equal(r.priorMove.changedFileCount, 26);
  assert.equal(r.priorMove.overlapCount, 7);
  assert.equal(r.priorMove.unionChangedFileCount, 35);
  assert.equal(r.priorMove.testRangeIsUnion, true);
  assert.deepEqual(r.priorMove.overlapWithCurrentMove, [
    "CHANGELOG.md",
    "src/landing.html",
    "src/server.mjs",
    "src/site-mode.mjs",
    "src/site/assets/site.css",
    "src/site/docs.html",
    "test/site-mode.test.mjs",
  ]);
});

test("protected surfaces: 13 byte-identical, 5 controlled edits, 6 controlled patches line-validated", () => {
  const r = realAudit();
  assert.equal(r.protected.total, 18);
  assert.equal(r.protected.unchangedCount, 13);
  assert.equal(r.protected.controlledEditedCount, 5);
  assert.equal(r.protected.allProtectedBlobPinned, true);
  assert.equal(r.protected.protectedSurfacesUnchanged, true);
  assert.deepEqual(r.protected.missing, []);
  assert.deepEqual(r.protected.blobMismatch, []);
  assert.deepEqual(r.protected.listedAsChanged, []);
  assert.deepEqual(r.protected.controlledEditedPaths, [
    "src/payment-mode.mjs",
    "src/payment-status.mjs",
    "src/evm-payment.mjs",
    "src/openapi.mjs",
    "src/preflight.mjs",
  ]);
  assert.equal(r.controlledEdits.files.length, 6);
  assert.equal(r.controlledEdits.allPatchesLineValidated, true);
  for (const entry of r.controlledEdits.files) {
    assert.equal(entry.patchValid, true, entry.path);
  }
  const server = r.controlledEdits.files.find((entry) => entry.path === "src/server.mjs");
  assert.equal(server.protected, false);
  assert.equal(server.additions, 2);
  assert.equal(server.deletions, 2);
  assert.equal(classifyChangedPath("src/recovery.mjs"), "terms_surface");
  assert.equal(classifyChangedPath("src/config.mjs"), "terms_surface");
  assert.equal(classifyChangedPath("unlisted/new-paid-module.mjs"), "terms_surface");
  assert.equal(classifyChangedPath("src/payment-status.mjs"), "answers_and_descriptions");
  assert.equal(classifyChangedPath("src/server.mjs"), "answers_and_descriptions");
  assert.equal(classifyChangedPath("src/routers.mjs"), "shared_route_file_restricted_additions");
  assert.equal(classifyChangedPath("src/site/lcx.html"), "website_ui");
  assert.equal(classifyChangedPath("src/swap-example.mjs"), "free_read_only_example");
});

test("vocabulary rename: before contradiction fixed, after own state, recovery pending, limits held", () => {
  const r = realAudit();
  assert.equal(r.vocabulary.before.state, "can_still_be_paid");
  assert.equal(r.vocabulary.before.reason, "pending");
  assert.equal(r.vocabulary.before.safeToPayAgain, false);
  assert.equal(r.vocabulary.before.transactionNamed, false);
  assert.equal(r.vocabulary.before.stateNameContradictsSafetyFlag, true);
  assert.equal(r.vocabulary.after.cancelledUnder60.state, "cancelled_not_final");
  assert.equal(r.vocabulary.after.cancelledUnder60.reason, "cancelled_not_final");
  assert.equal(r.vocabulary.after.cancelledUnder60.safeToPayAgain, false);
  assert.equal(r.vocabulary.after.cancelledUnder60.transactionNamed, true);
  assert.equal(r.vocabulary.after.cancelledUnder60.stateNameContradictsSafetyFlag, false);
  assert.equal(r.vocabulary.after.cancelledUnder60.ownState, true);
  assert.equal(r.vocabulary.after.atOrAfter60.state, "never_paid");
  assert.equal(r.vocabulary.after.atOrAfter60.safeToPayAgain, true);
  const f = r.vocabulary.findings;
  assert.equal(f.ownStateNamed, true);
  assert.equal(f.transactionNamed, true);
  assert.equal(f.stateNameNeverContradictsSafetyFlag, true);
  assert.equal(f.sixtySecondBoundaryNeverPaid, true);
  assert.equal(f.recoveryStillSeesPending, true);
  assert.equal(f.recoveryRulesUnchanged, true);
  assert.deepEqual(f.limitsUnchanged, {
    prices: true,
    statusCodes: true,
    tenMinuteWindow: true,
    threeReplays: true,
  });
  assert.equal(f.preflightDistinguishesBlockBoundPass, true);
  assert.equal(f.frozenPacketStillStands, true);
  assert.equal(f.frozenPacketRewritten, false);
  assert.equal(f.verify402StateVocabularyOnly, true);
  assert.equal(f.expectationRepinRequired, true);
  assert.equal(r.frozenTable.frozenTableStands, true);
  assert.equal(r.frozenTable.packetPinMatches, true);
  assert.equal(r.frozenTable.stateVocabularyAlignedWithPacket, true);
  const evmPatch = patchEntry(loadEvidence(), "production", "src/evm-payment.mjs").patch;
  assert.match(evmPatch, /status: "pending", cancellation: log\.transactionHash \?\? null/);
  const statusPatch = patchEntry(loadEvidence(), "production", "src/payment-status.mjs").patch;
  assert.match(statusPatch, /cancelled_not_final/);
  // The safeToPayAgain rule is unchanged, so it must not appear as a changed line.
  assert.doesNotMatch(statusPatch, /^[-+].*safeToPayAgain/m);
  assert.match(statusPatch, /^-  const status = found\.status === "paid"/m);
});

test("negative control: unexpected controlled edit line, count or shared paid route fails closed", () => {
  const evm = clone(loadEvidence());
  const evmPatch = patchEntry(evm, "production", "src/evm-payment.mjs");
  evmPatch.patch = evmPatch.patch.replace(
    "+          return { status: \"pending\", cancellation: log.transactionHash ?? null, ...at };",
    "+          return { status: \"paid\", cancellation: log.transactionHash ?? null, ...at };",
  );
  const rEvm = auditRepinVocabularyEvidence(evm);
  assert.equal(rEvm.claimHolds, false);
  assert.ok(
    rEvm.invariantFailures.some((code) =>
      code.startsWith("controlled_patch_not_restricted:production:src/evm-payment.mjs:"),
    ),
  );

  const server = clone(loadEvidence());
  const serverEntry = patchEntry(server, "test", "src/server.mjs");
  serverEntry.patch = serverEntry.patch.replace(
    "+const lcxExample = createExample(\"lcx\");",
    "+app.post(\"/preflight-pay\", handler);",
  );
  const rServer = auditRepinVocabularyEvidence(server);
  assert.equal(rServer.claimHolds, false);
  assert.ok(
    rServer.invariantFailures.some((code) =>
      code.startsWith("controlled_patch_not_restricted:test:src/server.mjs:"),
    ),
  );

  const routers = clone(loadEvidence());
  const routersEntry = routers.sharedFilePatches.find((entry) => entry.path === "src/routers.mjs");
  routersEntry.patch = routersEntry.patch.replace(
    "+export async function routerExample(id) {",
    "+export async function paidRoute(id) {",
  );
  const rRouters = auditRepinVocabularyEvidence(routers);
  assert.equal(rRouters.claimHolds, false);
  assert.ok(
    rRouters.invariantFailures.some((code) =>
      code.startsWith("shared_patch_not_restricted:test:src/routers.mjs:"),
    ),
  );
});

test("negative control: changed non-controlled protected file, missing surface or blob mismatch fails", () => {
  const changed = clone(loadEvidence());
  const config = changed.moves.production.changedFiles.find((f) => f.path === "src/config.mjs");
  assert.equal(config, undefined);
  changed.moves.production.changedFiles.push({
    path: "src/config.mjs",
    status: "modified",
    additions: 1,
    deletions: 1,
    blobBefore: PROTECTED_BLOBS["src/config.mjs"].before,
    blobAfter: PROTECTED_BLOBS["src/config.mjs"].after,
  });
  changed.moves.production.changedFileCount = changed.moves.production.changedFiles.length;
  const rChanged = auditRepinVocabularyEvidence(changed);
  assert.equal(rChanged.claimHolds, false);
  assert.equal(rChanged.moves.production.termsChanged, true);
  assert.ok(rChanged.invariantFailures.includes("protected_surface_listed_as_changed:src/config.mjs"));
  assert.ok(rChanged.invariantFailures.includes("terms_surface_changed:production:src/config.mjs"));

  const mismatch = clone(loadEvidence());
  const rec = mismatch.protectedSurfaces.find((entry) => entry.path === "src/recovery.mjs");
  rec.blobAfter = "a".repeat(40);
  const rMismatch = auditRepinVocabularyEvidence(mismatch);
  assert.equal(rMismatch.claimHolds, false);
  assert.ok(rMismatch.invariantFailures.includes("protected_surface_blob_mismatch:src/recovery.mjs"));
  assert.equal(rMismatch.protected.protectedSurfacesUnchanged, false);

  const missing = clone(loadEvidence());
  missing.protectedSurfaces = missing.protectedSurfaces.filter((entry) => entry.path !== "src/openapi.mjs");
  const rMissing = auditRepinVocabularyEvidence(missing);
  assert.equal(rMissing.claimHolds, false);
  assert.ok(rMissing.invariantFailures.includes("protected_surface_missing:src/openapi.mjs"));
  assert.equal(rMissing.protected.allProtectedBlobPinned, false);
});

test("negative control: pin, notice file list and prior-move composition mismatches fail", () => {
  const pin = clone(loadEvidence());
  pin.notice.productionAfter = "b".repeat(40);
  pin.moves.production.headCommit = "b".repeat(40);
  const rPin = auditRepinVocabularyEvidence(pin);
  assert.equal(rPin.claimHolds, false);
  assert.equal(rPin.pins.bothOnPinnedHead, false);
  assert.ok(rPin.invariantFailures.includes("pin_after_not_pinned_head"));
  assert.ok(rPin.invariantFailures.includes("production_move_base_mismatch") === false);

  const notice = clone(loadEvidence());
  notice.notice.listedFiles.pop();
  notice.notice.listedFiles.push("src/recovery.mjs");
  notice.notice.listedFiles.push("src/unlisted.mjs");
  const rNotice = auditRepinVocabularyEvidence(notice);
  assert.equal(rNotice.claimHolds, false);
  assert.ok(rNotice.invariantFailures.includes("notice_listed_file_count_mismatch"));
  assert.ok(rNotice.invariantFailures.includes("notice_file_not_in_production_diff:src/recovery.mjs"));
  assert.ok(rNotice.invariantFailures.includes("notice_file_not_in_production_diff:src/unlisted.mjs"));
  assert.equal(rNotice.noticeScope.listedFilesMatchProductionDiff, false);

  const prior = clone(loadEvidence());
  prior.priorMove.overlapWithCurrentMove.pop();
  const rPrior = auditRepinVocabularyEvidence(prior);
  assert.equal(rPrior.claimHolds, false);
  assert.ok(rPrior.invariantFailures.includes("test_range_union_count_mismatch"));

  const stays = clone(loadEvidence());
  stays.notice.testInstanceStays = true;
  const rStays = auditRepinVocabularyEvidence(stays);
  assert.equal(rStays.claimHolds, false);
  assert.ok(rStays.invariantFailures.includes("test_stays_claim_contradicts_move"));
});

test("negative control: vocabulary, limit claim, preflight and frozen-packet claims fail closed", () => {
  const vocab = clone(loadEvidence());
  vocab.vocabulary.after.cancelledUnder60.state = "can_still_be_paid";
  const rVocab = auditRepinVocabularyEvidence(vocab);
  assert.equal(rVocab.claimHolds, false);
  assert.ok(rVocab.invariantFailures.includes("vocabulary_after_cancelled_state_mismatch"));
  assert.ok(rVocab.invariantFailures.includes("vocabulary_after_state_contradicts_safety_flag"));

  const limit = clone(loadEvidence());
  limit.vocabulary.limitsUnchanged.prices = false;
  limit.vocabulary.limitsUnchanged.threeReplays = false;
  const rLimit = auditRepinVocabularyEvidence(limit);
  assert.equal(rLimit.claimHolds, false);
  assert.ok(rLimit.invariantFailures.includes("limit_claim_false:prices"));
  assert.ok(rLimit.invariantFailures.includes("limit_claim_false:threeReplays"));
  assert.equal(rLimit.frozenTable.frozenTableStands, false);

  const preflight = clone(loadEvidence());
  preflight.vocabulary.preflight.passWithoutBlock = "passed at this block";
  const rPreflight = auditRepinVocabularyEvidence(preflight);
  assert.equal(rPreflight.claimHolds, false);
  assert.ok(rPreflight.invariantFailures.includes("preflight_wording_or_verdict_claim_mismatch"));

  const frozen = clone(loadEvidence());
  frozen.frozenPacket.packetSha256 = "0".repeat(64);
  const rFrozen = auditRepinVocabularyEvidence(frozen);
  assert.equal(rFrozen.claimHolds, false);
  assert.ok(rFrozen.invariantFailures.includes("frozen_packet_does_not_match_known_auth_state_v02"));
  assert.equal(rFrozen.frozenTable.frozenTableStands, false);

  const rewrite = clone(loadEvidence());
  rewrite.vocabulary.frozenPacketAlignment.packetRewritten = true;
  const rRewrite = auditRepinVocabularyEvidence(rewrite);
  assert.equal(rRewrite.claimHolds, false);
  assert.ok(rRewrite.invariantFailures.includes("frozen_packet_alignment_claim_mismatch"));
});

test("CLI prints canonical PASS and exits non-zero on mutated evidence", () => {
  const pass = spawnSync(process.execPath, [MODULE_PATH, "--evidence", EVIDENCE_PATH], {
    encoding: "utf8",
  });
  assert.equal(pass.status, 0, pass.stderr);
  assert.equal(pass.stdout.trim(), canonicalJson(realAudit()));
  const parsed = JSON.parse(pass.stdout);
  assert.equal(parsed.claimHolds, true);

  const dir = mkdtempSync(join(tmpdir(), "cg-repin-vocab-"));
  try {
    const mutated = loadEvidence();
    mutated.vocabulary.after.cancelledUnder60.transactionNamed = false;
    const path = join(dir, "mutated.json");
    writeFileSync(path, JSON.stringify(mutated));
    const fail = spawnSync(process.execPath, [MODULE_PATH, "--evidence", path], {
      encoding: "utf8",
    });
    assert.equal(fail.status, 1, fail.stderr);
    const report = JSON.parse(fail.stdout);
    assert.equal(report.claimHolds, false);
    assert.ok(report.invariantFailures.includes("vocabulary_after_cancelled_state_mismatch"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const usage = spawnSync(process.execPath, [MODULE_PATH], { encoding: "utf8" });
  assert.equal(usage.status, 2);
  assert.match(usage.stderr, /usage: repin-vocab-audit\.mjs --evidence/);
});
