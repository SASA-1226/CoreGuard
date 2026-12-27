import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  CANONICALIZATION,
  NEAR_SCOPE,
  PACKET_ID,
  SPEC,
  branchSummary,
  canonicalJson,
  canonicalizeTxKey,
  evaluateResignEvidence,
  gradeLegacyRow,
  isEditDistanceOne,
  packetDigest,
  publicReport,
  runPacket,
} from "../../packages/x402/resign-evidence-v03.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-resign-evidence-v0.3.json");
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT = runPacket(PACKET);
const BY_ID = new Map(REPORT.cases.map((c) => [c.caseId, c.result]));

const ATTEMPT = {
  purchaseId: "INV-4253-001",
  network: "hedera:testnet",
  asset: "0.0.7208",
  payer: "0.0.1001",
  amount: "4000",
  transactionId: "0.0.1001@1766188800.000000000",
  validStartTimestamp: "1766188800.000000000",
  validDurationSeconds: "120",
};
const RP = { node: "hedera:mirror:testnet", at: "2026-12-23T10:11:00Z" };
const clone = (v) => JSON.parse(JSON.stringify(v));
const railTx = (over = {}) => ({
  transactionId: ATTEMPT.transactionId,
  consensusTimestamp: "1766188805.123456789",
  result: "SUCCESS",
  ...over,
});
const lookup = (over = {}) => ({
  coveredThroughConsensusTimestamp: "1766188920.000000001",
  finalized: true,
  readPosition: RP,
  ...over,
});

test("x402 resign-evidence v0.3: frozen packet runs 28/28 with separate rows for cause split, attribution, read position, near entry and format equivalence", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.supersedes, "x402-resign-evidence-v0.2");
  assert.equal(REPORT.passed, 28);
  assert.equal(REPORT.failed, 0);
  assert.equal(REPORT.cases.length, 28);
  assert.ok(BOUNDARY.includes("finality is a caller-supplied claim"));
  assert.ok(BOUNDARY.includes("VERIFIED != SAFE"));

  const unlocked = BY_ID.get("fresh-signature-absent-after-coverage-finalized-claim");
  assert.equal(unlocked.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(unlocked.action, "retry_never_landed");
  assert.equal(unlocked.resignPermitted, true);
  assert.equal(unlocked.newAuthorizationRequired, true);
  assert.deepEqual(unlocked.finalityClaim, {
    present: true,
    value: true,
    source: "caller",
    verifiedByChecker: false,
  });
  assert.deepEqual(unlocked.coverageClaim, {
    coveredThrough: "1766188920.000000001",
    source: "caller",
  });
  assert.deepEqual(unlocked.readPosition, {
    node: "hedera:mirror:testnet",
    at: "2026-12-23T10:11:00Z",
    source: "caller",
  });

  const undeclared = BY_ID.get("finality-field-omitted-holds");
  const declaredFalse = BY_ID.get("finality-declared-false-holds");
  const malformed = BY_ID.get("finality-malformed-string-holds");
  assert.equal(undeclared.verdict, "pending_unknown");
  assert.equal(undeclared.holdCause, "finality_undeclared");
  assert.equal(undeclared.reason, "rail_finality_undeclared");
  assert.equal(declaredFalse.verdict, "pending_unknown");
  assert.equal(declaredFalse.holdCause, "finality_declared_unfinalized");
  assert.equal(declaredFalse.reason, "rail_finality_declared_unfinalized");
  assert.equal(malformed.holdCause, "finality_malformed");
  assert.equal(malformed.reason, "rail_finality_malformed");
  assert.equal(undeclared.holdCause === declaredFalse.holdCause, false);
  for (const row of [undeclared, declaredFalse, malformed]) {
    assert.equal(row.resignPermitted, false);
    assert.equal(row.coveredThrough, "1766188920.000000001");
    assert.equal(row.coverageMinusValidUntilSeconds, "0.000000001");
  }
  assert.deepEqual(undeclared.finalityClaim, {
    present: false,
    value: null,
    source: null,
    verifiedByChecker: false,
  });
  assert.equal(declaredFalse.finalityClaim.value, false);
  assert.equal(declaredFalse.finalityClaim.source, "caller");
  assert.equal(declaredFalse.finalityClaim.verifiedByChecker, false);

  const noReadPosition = BY_ID.get("finalized-coverage-without-read-position-holds");
  assert.equal(noReadPosition.verdict, "pending_unknown");
  assert.equal(noReadPosition.holdCause, "read_position_absent");
  assert.equal(noReadPosition.reason, "rail_read_position_absent");
  assert.equal(noReadPosition.coveredThrough, "1766189200.000000000");
  assert.equal(noReadPosition.coverageMinusValidUntilSeconds, "280.000000000");
  assert.equal(noReadPosition.resignPermitted, false);

  const malformedReadPosition = BY_ID.get("read-position-malformed-holds");
  assert.equal(malformedReadPosition.holdCause, "read_position_malformed");
  assert.equal(malformedReadPosition.reason, "rail_read_position_malformed");

  const near = BY_ID.get("near-entry-one-edit-holds-named");
  assert.equal(near.verdict, "pending_unknown");
  assert.equal(near.holdCause, "near_entry_present");
  assert.equal(near.reason, "rail_near_entry_present");
  assert.equal(near.resignPermitted, false);
  assert.deepEqual(near.nearEntries, [
    { transactionId: "0.0.1001@1766188800.00000000", distance: 1 },
  ]);
  assert.equal(near.nearPrintAudience, "key_supplier_only");
  assert.deepEqual(near.nearScope, { ...NEAR_SCOPE, fields: ["transactionId"] });
  assert.equal(near.finalityClaim, null, "near hold precedes the absence path");

  const nearMultiple = BY_ID.get("near-entries-multiple-ambiguous");
  assert.equal(nearMultiple.holdCause, "near_entries_ambiguous");
  assert.equal(nearMultiple.nearEntries.length, 2);
  assert.equal(nearMultiple.resignPermitted, false);

  const formatBound = BY_ID.get("format-equivalent-mirror-dash-binds-printed");
  assert.equal(formatBound.verdict, "settled_confirmed");
  assert.equal(formatBound.railBinding, "format_equivalent");
  assert.equal(formatBound.railStatus, "settled");
  assert.equal(formatBound.railMatchedEntries, 1);
  assert.equal(formatBound.railBindingPrint.rawKey, "0.0.1001@1766188800.000000000");
  assert.equal(formatBound.railBindingPrint.rawEntryId, "0.0.1001-1766188800-000000000");
  assert.equal(formatBound.railBindingPrint.canonicalEntryId, "0.0.1001@1766188800.000000000");
  assert.deepEqual(formatBound.railBindingPrint.canonicalization, {
    id: "cg-x402-txkey-canon/1",
    version: 1,
  });
  assert.equal(formatBound.railBindingPrint.rawAndCanonicalPrinted, true);
  assert.equal(formatBound.railBindingPrint.silentNormalization, false);

  const formatDuplicate = BY_ID.get("format-equivalent-duplicate-copies-ambiguous");
  assert.equal(formatDuplicate.holdCause, "rail_ambiguous");
  assert.equal(formatDuplicate.railMatchedEntries, 2);
  assert.equal(formatDuplicate.railBindingPrint.everyCopyFlagged, true);
  assert.equal(formatDuplicate.railBindingPrint.copies.length, 2);
  assert.equal(formatDuplicate.resignPermitted, false);

  const evmBound = BY_ID.get("evm-format-equivalent-uppercase-binds-printed");
  assert.equal(evmBound.verdict, "settled_confirmed");
  assert.equal(evmBound.railBinding, "format_equivalent");
  assert.equal(evmBound.railBindingPrint.rawEntryId, evmBound.railBindingPrint.rawEntryId.toUpperCase().replace(/^0X/, "0x"));
  assert.notEqual(evmBound.railBindingPrint.rawEntryId, evmBound.railBindingPrint.canonicalEntryId);
  assert.equal(evmBound.railBindingPrint.silentNormalization, false);

  const evmNear = BY_ID.get("evm-one-digit-different-holds-named");
  assert.equal(evmNear.holdCause, "near_entry_present");
  assert.equal(evmNear.resignPermitted, false);
  assert.equal(evmNear.nearEntries.length, 1);

  const different = BY_ID.get("genuinely-different-id-no-near-entry-unlocks");
  assert.equal(different.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(different.resignPermitted, true);
  assert.deepEqual(different.nearEntries, []);

  const legacy = BY_ID.get("legacy-row-without-hold-cause-grades-unknown-cause");
  assert.equal(legacy.verdict, "legacy_row_not_regradable");
  assert.equal(legacy.holdCause, "unknown_cause");
  assert.equal(legacy.resignPermitted, false);
  assert.equal(legacy.legacyGrading.gradedAs, "unknown_cause");
  assert.equal(legacy.legacyGrading.regradePermitted, false);
  assert.equal(
    legacy.legacyGrading.reason,
    "legacy_reason_conflates_undeclared_and_declared_unfinalized",
  );
  const legacyExplicit = BY_ID.get("legacy-row-with-explicit-cause-preserved");
  assert.equal(legacyExplicit.legacyGrading.gradedAs, "finality_declared_unfinalized");
  assert.equal(legacyExplicit.holdCause, "unknown_cause");
});

test("x402 resign-evidence v0.3: branch summary prints the pinned scope and public denominator without leaking near ids", () => {
  const summary = REPORT.branchSummary;
  assert.equal(summary.scope.metric, "levenshtein");
  assert.equal(summary.scope.distance, 1);
  assert.equal(summary.scope.on, "raw_not_folded");
  assert.equal(summary.scope.foldedIntoFormatEquivalence, "cg-x402-txkey-canon/1");
  assert.deepEqual(summary.scope.fields, ["transactionId"]);
  assert.equal(summary.absenceClaims, 14);
  assert.equal(summary.absenceClaimsWithNearEntry, 3);
  assert.equal(summary.nearBranchRatio, "3/14");
  assert.ok(summary.audienceNote.includes("party who supplied the search key only"));
  assert.equal(Object.prototype.hasOwnProperty.call(summary, "nearEntries"), false);
  assert.equal(JSON.stringify(summary).includes("transactionId\":\"0.0.1001"), false);

  const pub = publicReport(REPORT);
  const pubNear = pub.cases.find((c) => c.caseId === "near-entry-one-edit-holds-named").result;
  assert.deepEqual(pubNear.nearEntries, [{ redacted: true, distance: 1 }]);
  assert.equal(pubNear.nearEntriesRedacted, true);
  for (const c of pub.cases) {
    for (const entry of c.result.nearEntries ?? []) {
      assert.deepEqual(Object.keys(entry).sort(), ["distance", "redacted"]);
    }
  }
  assert.deepEqual(branchSummary(REPORT), summary);
});

test("x402 resign-evidence v0.3: canonicalization is named, versioned, narrow and never silent", () => {
  assert.deepEqual(CANONICALIZATION, { id: "cg-x402-txkey-canon/1", version: 1 });
  const dash = canonicalizeTxKey("  0.0.1001-1766188800-000000000  ");
  assert.equal(dash.canonical, "0.0.1001@1766188800.000000000");
  assert.equal(dash.folded, true);
  assert.equal(dash.ruleId, "cg-x402-txkey-canon/1");
  assert.equal(dash.ruleVersion, 1);
  assert.equal(canonicalizeTxKey("0.0.1001@1766188800.000000000").folded, false);

  const evmUpper = "0x" + "AB".repeat(32);
  assert.equal(canonicalizeTxKey(evmUpper).canonical, "0x" + "ab".repeat(32));
  assert.equal(canonicalizeTxKey(evmUpper).rule, "evm-txhash-lowercase");

  // base58 is case-sensitive: case is never folded for a non-hex key.
  const b58a = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
  const b58b = "5verv8nmvzbjmekv8xnrlkeawrtsz9coskdyjcjjbrnbjlgp8uirbgmqpjkhoro4tjf3zprzrfmbv6ujkdiszkquw";
  assert.notEqual(canonicalizeTxKey(b58a).canonical, canonicalizeTxKey(b58b).canonical);

  // A one-digit difference changes the canonical form: it is near, never equal.
  assert.notEqual(
    canonicalizeTxKey("0.0.1001@1766188800.000000000").canonical,
    canonicalizeTxKey("0.0.1001@1766188800.000000001").canonical,
  );
  assert.notEqual(
    canonicalizeTxKey("0.0.1001-1766188800-000000000").canonical,
    canonicalizeTxKey("0.0.1001-1766188800-000000001").canonical,
  );

  // isEditDistanceOne covers insert, delete and substitute, and rejects 2 edits.
  assert.equal(isEditDistanceOne("abcdef", "abcdeg"), true);
  assert.equal(isEditDistanceOne("abcdef", "abcde"), true);
  assert.equal(isEditDistanceOne("abcdef", "abcdf"), true);
  assert.equal(isEditDistanceOne("abcdef", "abcd"), false);
  assert.equal(isEditDistanceOne("abcdef", "abxyef"), false);
  assert.equal(isEditDistanceOne("abcdef", "abcdef"), false);
  assert.equal(isEditDistanceOne(42, "abcdef"), false);
});

test("x402 resign-evidence v0.3: near entry and absence gates are load-bearing at the 1 ns boundary", () => {
  const at = evaluateResignEvidence(
    { attempt: clone(ATTEMPT), rail: { transactions: [], lookup: lookup({ coveredThroughConsensusTimestamp: "1766188920.000000000" }) } },
    "at",
  );
  assert.equal(at.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(at.coverageMinusValidUntilSeconds, "0.000000000");
  assert.equal(at.resignPermitted, true);

  const before = evaluateResignEvidence(
    { attempt: clone(ATTEMPT), rail: { transactions: [], lookup: lookup({ coveredThroughConsensusTimestamp: "1766188919.999999999" }) } },
    "before",
  );
  assert.equal(before.verdict, "pending_unknown");
  assert.equal(before.holdCause, "coverage_short");
  assert.equal(before.coverageMinusValidUntilSeconds, "-0.000000001");
  assert.equal(before.resignPermitted, false);

  // Identical finalized lookup + one near entry: must hold, never unlock.
  const withNear = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: {
        transactions: [railTx({ transactionId: "0.0.1001@1766188800.000000001" })],
        lookup: lookup({ coveredThroughConsensusTimestamp: "1766189999.000000000" }),
      },
    },
    "with-near",
  );
  assert.equal(withNear.verdict, "pending_unknown");
  assert.equal(withNear.holdCause, "near_entry_present");
  assert.equal(withNear.resignPermitted, false);

  // Remove the near entry (far id): the same lookup unlocks.
  const withoutNear = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: {
        transactions: [railTx({ transactionId: "0.0.1002@1766190000.000000000" })],
        lookup: lookup({ coveredThroughConsensusTimestamp: "1766189999.000000000" }),
      },
    },
    "without-near",
  );
  assert.equal(withoutNear.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(withoutNear.resignPermitted, true);

  // Declared finality never substitutes for coverage.
  const shortWithFinal = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: { transactions: [], lookup: lookup({ coveredThroughConsensusTimestamp: "1766188900.000000000" }) },
    },
    "short-final",
  );
  assert.equal(shortWithFinal.holdCause, "coverage_short");
  assert.equal(shortWithFinal.resignPermitted, false);

  // Result text never decides; one-edit entry is never bound as a positive row.
  const failedText = evaluateResignEvidence({ attempt: clone(ATTEMPT), resultText: "failed" }, "t1");
  const successText = evaluateResignEvidence({ attempt: clone(ATTEMPT), resultText: "success" }, "t2");
  assert.equal(failedText.verdict, successText.verdict);
  assert.equal(failedText.resignPermitted, false);

  const nearOneOff = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: { transactions: [railTx({ transactionId: "0.0.1001@1766188800.000000001" })] },
    },
    "near-one-off",
  );
  assert.notEqual(nearOneOff.verdict, "settled_confirmed");
  assert.equal(nearOneOff.nearEntries.length, 1);
});

test("x402 resign-evidence v0.3: legacy grading never fills an absent cause and a mutated expectation fails the packet", () => {
  const noCause = gradeLegacyRow({ verdict: "pending_unknown", reason: "rail_lookup_unfinalized" });
  assert.equal(noCause.gradedAs, "unknown_cause");
  assert.equal(noCause.regradePermitted, false);
  const empty = gradeLegacyRow(null);
  assert.equal(empty.gradedAs, "unknown_cause");
  const explicit = gradeLegacyRow({ verdict: "pending_unknown", holdCause: "finality_undeclared" });
  assert.equal(explicit.gradedAs, "finality_undeclared");
  assert.equal(explicit.regradePermitted, false);

  const mutated = clone(PACKET);
  mutated.vectors.find((v) => v.id === "near-entry-one-edit-holds-named").expected.verdict =
    "not_landed_proven_per_caller_claim";
  const mutatedReport = runPacket(mutated);
  assert.equal(mutatedReport.failed, 1);

  assert.ok(packetDigest(PACKET).startsWith("f0afa360"));
  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
  assert.equal(evaluateResignEvidence(null, "x").action, "reject_input");
});
