import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  PACKET_ID,
  SEARCH_KEY_DIGEST,
  SPEC,
  branchSummary,
  canonicalJson,
  canonicalizeTxKey,
  evaluateResignEvidence,
  packetDigest,
  publicReport,
  runPacket,
  searchedKeyDigest,
} from "../../packages/x402/resign-evidence-v04.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-resign-evidence-v0.4.json");
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT = runPacket(PACKET);
const BY_ID = new Map(REPORT.cases.map((c) => [c.caseId, c.result]));
const clone = (v) => JSON.parse(JSON.stringify(v));

const ATTEMPT = {
  purchaseId: "INV-4293-FOLD-001",
  network: "hedera:testnet",
  asset: "0.0.7208",
  payer: "0.0.1001",
  amount: "4000",
  transactionId: "0.0.1001@1766188800.000000000",
  validStartTimestamp: "1766188800.000000000",
  validDurationSeconds: "120",
};
const LOOKUP = {
  coveredThroughConsensusTimestamp: "1766188920.000000001",
  finalized: true,
  readPosition: { node: "hedera:mirror:testnet", at: "2026-12-23T10:11:00Z" },
};

test("x402 resign-evidence v0.4: frozen 30-vector packet passes 30/30 and keeps v0.3 rows unchanged except additive fields", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.supersedes, "x402-resign-evidence-v0.3");
  assert.equal(REPORT.passed, 30);
  assert.equal(REPORT.failed, 0);
  assert.equal(REPORT.cases.length, 30);
  assert.ok(BOUNDARY.includes("VERIFIED != SAFE"));
  assert.equal(packetDigest(PACKET), "2a6a9eae481a6f650d41bbec000d21570f93fae19f30f4e06440b217dea28865");

  const v03 = JSON.parse(readFileSync(join(REPO, "spec", "x402-resign-evidence-v0.3.json"), "utf8"));
  for (const old of v03.vectors) {
    const result = BY_ID.get(old.id);
    assert.ok(result, `old vector ${old.id} must still be present`);
    for (const key of [
      "verdict",
      "action",
      "holdCause",
      "resignPermitted",
      "newAuthorizationRequired",
      "railStatus",
      "railBinding",
      "nearEntries",
      "nearScope",
    ]) {
      assert.deepEqual(result[key], old.expected[key], `${old.id}.${key} must not move in v0.4`);
    }
  }
});

test("x402 resign-evidence v0.4: every searched-key digest recomputes from the named basis and groups reconcile the denominator", () => {
  assert.deepEqual(SEARCH_KEY_DIGEST, {
    id: "cg-x402-searched-key-digest/1",
    version: 1,
    hash: "sha256",
    input: "raw_transactionId",
    encoding: "utf-8",
    domainSeparator: "cg-x402-searched-key-digest/1\u0000",
    recompute: "lowercase hex sha256 over utf8(domainSeparator + raw_transactionId)",
  });

  // A stranger holding a candidate key can recompute the digest without any
  // raw key in the public summary.
  const candidate = ATTEMPT.transactionId;
  const expectedDigest = createHash("sha256")
    .update(Buffer.from("cg-x402-searched-key-digest/1\u0000" + candidate, "utf8"))
    .digest("hex");
  assert.equal(searchedKeyDigest(candidate), expectedDigest);
  assert.equal(searchedKeyDigest("0.0.1001@1766188800.000000001"), searchedKeyDigest("0.0.1001@1766188800.000000001"));
  assert.notEqual(searchedKeyDigest(candidate), searchedKeyDigest("0.0.1001@1766188800.000000001"));
  assert.equal(searchedKeyDigest(42), null);

  const summary = REPORT.branchSummary;
  assert.equal(summary.scope.on, "raw_not_folded");
  assert.equal(summary.absenceClaims, 16);
  assert.equal(summary.absenceClaimsWithNearEntry, 4);
  assert.equal(summary.nearBranchRatio, "4/16");
  assert.equal(summary.denominatorReconciles, true);
  assert.equal(summary.groupedAbsenceClaims, 16);
  assert.equal(summary.groupedAbsenceClaimsWithNearEntry, 4);
  assert.equal(summary.searchedKeyDigestRows, 28);
  assert.deepEqual(summary.denominatorBasis, SEARCH_KEY_DIGEST);
  const mainGroup = summary.bySearchedKey.find((g) => g.searchedKeyDigest === expectedDigest);
  assert.ok(mainGroup, "the main key digest must be published beside its count");
  assert.equal(mainGroup.absenceClaims, 14);
  assert.equal(mainGroup.absenceClaimsWithNearEntry, 2);
  assert.equal(mainGroup.nearBranchRatio, "2/14");
  for (const group of summary.bySearchedKey) {
    assert.match(group.searchedKeyDigest, /^[0-9a-f]{64}$/);
    assert.equal(group.nearBranchRatio, `${group.absenceClaimsWithNearEntry}/${group.absenceClaims}`);
    assert.equal(Object.prototype.hasOwnProperty.call(group, "transactionId"), false);
  }
  const sumAbsence = summary.bySearchedKey.reduce((n, g) => n + g.absenceClaims, 0);
  const sumNear = summary.bySearchedKey.reduce((n, g) => n + g.absenceClaimsWithNearEntry, 0);
  assert.equal(sumAbsence, summary.absenceClaims);
  assert.equal(sumNear, summary.absenceClaimsWithNearEntry);

  // The public summary carries no raw searched key and no near entry id.
  const summaryText = JSON.stringify(summary);
  assert.equal(summaryText.includes(candidate), false);
  assert.equal(summaryText.includes("\"transactionId\":"), false);
  const pub = publicReport(REPORT);
  const pubNear = pub.cases.find((c) => c.caseId === "near-entry-one-edit-holds-named").result;
  assert.deepEqual(pubNear.nearEntries, [{ redacted: true, distance: 1 }]);
  assert.equal(pubNear.nearEntriesRedacted, true);
  assert.equal(pubNear.searchedKeyDigest, expectedDigest);
  assert.deepEqual(branchSummary(REPORT), summary);
});

test("x402 resign-evidence v0.4: fold counterfactual reports both directions while identity binding stays fixed", () => {
  const moveToNear = BY_ID.get("raw-absence-folded-key-finds-near");
  assert.equal(moveToNear.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(moveToNear.resignPermitted, true);
  assert.equal(moveToNear.railStatus, "absent_after_coverage");
  assert.equal(moveToNear.foldCounterfactual.rawNearCount, 0);
  assert.equal(moveToNear.foldCounterfactual.canonicalNearCount, 1);
  assert.equal(moveToNear.foldCounterfactual.rawBranch, "absence_path");
  assert.equal(moveToNear.foldCounterfactual.canonicalBranch, "near_entry_present");
  assert.equal(moveToNear.foldCounterfactual.foldWouldMoveBetweenBranches, true);
  assert.equal(moveToNear.foldCounterfactual.canonicalKeyDigest, moveToNear.searchedKeyDigest);

  const moveToAbsence = BY_ID.get("near-row-folded-key-moves-to-absence");
  assert.equal(moveToAbsence.verdict, "pending_unknown");
  assert.equal(moveToAbsence.holdCause, "near_entry_present");
  assert.equal(moveToAbsence.resignPermitted, false);
  assert.equal(moveToAbsence.foldCounterfactual.rawNearCount, 1);
  assert.equal(moveToAbsence.foldCounterfactual.canonicalNearCount, 0);
  assert.equal(moveToAbsence.foldCounterfactual.rawBranch, "near_entry_present");
  assert.equal(moveToAbsence.foldCounterfactual.canonicalBranch, "absence_path");
  assert.equal(moveToAbsence.foldCounterfactual.foldWouldMoveBetweenBranches, true);
  assert.notEqual(
    moveToAbsence.foldCounterfactual.canonicalKeyDigest,
    moveToAbsence.searchedKeyDigest,
  );

  assert.equal(moveToAbsence.foldCounterfactual.canonicalKeyDigest, searchedKeyDigest(canonicalizeTxKey("0.0.1001-1766188800-000000000").canonical));

  const summary = REPORT.branchSummary.foldCounterfactual;
  assert.equal(summary.rowsChecked, 16);
  assert.equal(summary.rawNearRows, 4);
  assert.equal(summary.canonicalNearRows, 4);
  assert.equal(summary.rowsThatWouldMove, 2);
  assert.equal(summary.canonicalization.id, "cg-x402-txkey-canon/1");

  // Identity binding is unchanged: format-equivalent still binds, exact still binds.
  const formatBound = BY_ID.get("format-equivalent-mirror-dash-binds-printed");
  assert.equal(formatBound.verdict, "settled_confirmed");
  assert.equal(formatBound.railBinding, "format_equivalent");
  assert.equal(formatBound.foldCounterfactual, null, "identity-bound rows skip the near counterfactual");
});

test("x402 resign-evidence v0.4: a changed digit never folds and the near hold is load-bearing at the 1 ns boundary", () => {
  const near = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: {
        transactions: [
          { transactionId: "0.0.1001@1766188800.000000001", consensusTimestamp: "1766188805.123456789", result: "SUCCESS" },
        ],
        lookup: clone(LOOKUP),
      },
    },
    "near",
  );
  assert.equal(near.verdict, "pending_unknown");
  assert.equal(near.holdCause, "near_entry_present");
  assert.equal(near.resignPermitted, false);
  assert.equal(near.foldCounterfactual.rawNearCount, 1);
  assert.equal(near.foldCounterfactual.canonicalNearCount, 1);
  assert.equal(near.foldCounterfactual.foldWouldMoveBetweenBranches, false);

  const at = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: {
        transactions: [],
        lookup: { ...LOOKUP, coveredThroughConsensusTimestamp: "1766188920.000000000" },
      },
    },
    "at",
  );
  assert.equal(at.verdict, "not_landed_proven_per_caller_claim");
  assert.equal(at.coverageMinusValidUntilSeconds, "0.000000000");

  const before = evaluateResignEvidence(
    {
      attempt: clone(ATTEMPT),
      rail: {
        transactions: [],
        lookup: { ...LOOKUP, coveredThroughConsensusTimestamp: "1766188919.999999999" },
      },
    },
    "before",
  );
  assert.equal(before.holdCause, "coverage_short");
  assert.equal(before.coverageMinusValidUntilSeconds, "-0.000000001");
  assert.equal(before.resignPermitted, false);

  const legacy = BY_ID.get("legacy-row-without-hold-cause-grades-unknown-cause");
  assert.equal(legacy.searchedKeyDigest, null);
  assert.equal(legacy.foldCounterfactual, null);
});

test("x402 resign-evidence v0.4: a mutated expectation fails the packet and canonical JSON stays deterministic", () => {
  const mutated = clone(PACKET);
  mutated.vectors.find((v) => v.id === "raw-absence-folded-key-finds-near").expected.verdict =
    "pending_unknown";
  const mutatedReport = runPacket(mutated);
  assert.equal(mutatedReport.failed, 1);
  assert.equal(mutatedReport.cases.length, 30);

  const nearMutated = clone(PACKET);
  nearMutated.vectors.find((v) => v.id === "near-row-folded-key-moves-to-absence").expected.foldCounterfactual.foldWouldMoveBetweenBranches = false;
  const nearReport = runPacket(nearMutated);
  assert.equal(nearReport.failed, 1);
  assert.equal(nearReport.passed, 29);

  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
  assert.equal(evaluateResignEvidence(null, "x").action, "reject_input");
});
