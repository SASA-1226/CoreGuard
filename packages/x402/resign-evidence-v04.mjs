#!/usr/bin/env node
/**
 * resign-evidence-v04.mjs — CG-X402-RESIGN-EVIDENCE/1, packet cut v0.4.
 *
 * Additive over v0.3, which stays frozen and unchanged. Two additions:
 *
 *   1. Searched-key digest beside the denominator. Every row that reached
 *      the rail search prints `searchedKeyDigest`, the sha256 of a named,
 *      versioned domain separator plus the exact raw transactionId the
 *      caller searched. `branchSummary` groups absence claims by that digest
 *      and prints each group's `near/absence` ratio beside the overall ratio.
 *      A stranger can hash a candidate key and check the denominator without
 *      seeing whose transaction it was; the raw key never enters the summary.
 *
 *   2. Fold counterfactual. For every near/absence row the evaluator also
 *      measures the same pinned near scope on the canonical key produced by
 *      cg-x402-txkey-canon/1. It prints `rawNearCount`, `canonicalNearCount`,
 *      both branch names and `foldWouldMoveBetweenBranches`, and the public
 *      summary counts the rows that would move. Identity binding is not
 *      changed: exact and format-equivalent matching stay as in v0.3.
 *
 * What this is NOT: a signer, facilitator, chain client, mirror-node caller,
 * durable ledger, finality oracle or safety proof. Evidence is caller-supplied.
 * It makes no network call and stores nothing. VERIFIED != SAFE.
 *
 * Usage:
 *   node packages/x402/resign-evidence-v04.mjs --packet spec/x402-resign-evidence-v0.4.json
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY as BOUNDARY_V03,
  CANONICALIZATION,
  NEAR_SCOPE,
  SPEC as SPEC_V03,
  branchSummary as branchSummaryV03,
  canonicalJson,
  canonicalizeTxKey,
  evaluateResignEvidence as evaluateV03,
  gradeLegacyRow,
  isEditDistanceOne,
  packetDigest,
  publicReport as publicReportV03,
} from "./resign-evidence-v03.mjs";

export const SPEC = SPEC_V03;
export const PACKET_ID = "x402-resign-evidence-v0.4";
export const BOUNDARY = BOUNDARY_V03;

export const SEARCH_KEY_DIGEST = Object.freeze({
  id: "cg-x402-searched-key-digest/1",
  version: 1,
  hash: "sha256",
  input: "raw_transactionId",
  encoding: "utf-8",
  domainSeparator: "cg-x402-searched-key-digest/1\u0000",
  recompute: "lowercase hex sha256 over utf8(domainSeparator + raw_transactionId)",
});

export const ABSENCE_PATH_STATUSES = Object.freeze([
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
]);

export function searchedKeyDigest(raw) {
  if (typeof raw !== "string") return null;
  return createHash("sha256")
    .update(Buffer.from(SEARCH_KEY_DIGEST.domainSeparator + raw, "utf8"))
    .digest("hex");
}

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function nearBranch(key, txIds) {
  const count = txIds.filter((id) => isEditDistanceOne(key, id)).length;
  return {
    count,
    branch:
      count === 1 ? "near_entry_present" : count > 1 ? "near_entries_ambiguous" : "absence_path",
  };
}

export function evaluateResignEvidence(input, caseId = null) {
  const out = evaluateV03(input, caseId);
  const attempt = isObject(input) && isObject(input.attempt) ? input.attempt : null;
  const rawKey =
    attempt && typeof attempt.transactionId === "string" && attempt.transactionId.length > 0
      ? attempt.transactionId
      : null;
  out.searchedKeyDigest = rawKey === null ? null : searchedKeyDigest(rawKey);
  out.foldCounterfactual = null;

  const rail = isObject(input) ? input.rail : null;
  if (
    rawKey !== null &&
    typeof out.railStatus === "string" &&
    ABSENCE_PATH_STATUSES.includes(out.railStatus) &&
    isObject(rail) &&
    Array.isArray(rail.transactions)
  ) {
    const txIds = rail.transactions
      .filter((tx) => isObject(tx) && typeof tx.transactionId === "string" && tx.transactionId.length > 0)
      .map((tx) => tx.transactionId);
    const raw = nearBranch(rawKey, txIds);
    const canonicalKey = canonicalizeTxKey(rawKey).canonical;
    const canonical = nearBranch(
      canonicalKey,
      txIds.map((id) => canonicalizeTxKey(id).canonical),
    );
    out.foldCounterfactual = {
      canonicalization: { id: CANONICALIZATION.id, version: CANONICALIZATION.version },
      searchedKeyDigest: out.searchedKeyDigest,
      canonicalKeyDigest:
        canonicalKey === rawKey ? out.searchedKeyDigest : searchedKeyDigest(canonicalKey),
      rawNearCount: raw.count,
      canonicalNearCount: canonical.count,
      rawBranch: raw.branch,
      canonicalBranch: canonical.branch,
      foldWouldMoveBetweenBranches: raw.branch !== canonical.branch,
    };
  }
  return out;
}

export function branchSummary(report) {
  const base = branchSummaryV03(report);
  const groups = new Map();
  let digestRows = 0;
  let checked = 0;
  let rawNearRows = 0;
  let canonicalNearRows = 0;
  let moved = 0;

  for (const c of report.cases ?? []) {
    const r = c.result ?? {};
    if (typeof r.searchedKeyDigest === "string") digestRows += 1;
    if (
      typeof r.searchedKeyDigest === "string" &&
      typeof r.railStatus === "string" &&
      ABSENCE_PATH_STATUSES.includes(r.railStatus)
    ) {
      const current = groups.get(r.searchedKeyDigest) ?? {
        searchedKeyDigest: r.searchedKeyDigest,
        absenceClaims: 0,
        absenceClaimsWithNearEntry: 0,
      };
      current.absenceClaims += 1;
      if (r.railStatus === "near_entry_present" || r.railStatus === "near_entries_ambiguous") {
        current.absenceClaimsWithNearEntry += 1;
      }
      groups.set(r.searchedKeyDigest, current);
    }
    if (isObject(r.foldCounterfactual)) {
      checked += 1;
      if (r.foldCounterfactual.rawNearCount > 0) rawNearRows += 1;
      if (r.foldCounterfactual.canonicalNearCount > 0) canonicalNearRows += 1;
      if (r.foldCounterfactual.foldWouldMoveBetweenBranches) moved += 1;
    }
  }

  const bySearchedKey = [...groups.values()]
    .sort((a, b) => (a.searchedKeyDigest < b.searchedKeyDigest ? -1 : a.searchedKeyDigest > b.searchedKeyDigest ? 1 : 0))
    .map((g) => ({
      ...g,
      nearBranchRatio: `${g.absenceClaimsWithNearEntry}/${g.absenceClaims}`,
    }));
  const groupedAbsence = bySearchedKey.reduce((n, g) => n + g.absenceClaims, 0);
  const groupedNear = bySearchedKey.reduce((n, g) => n + g.absenceClaimsWithNearEntry, 0);

  return {
    ...base,
    denominatorBasis: { ...SEARCH_KEY_DIGEST },
    searchedKeyDigestRows: digestRows,
    groupedAbsenceClaims: groupedAbsence,
    groupedAbsenceClaimsWithNearEntry: groupedNear,
    denominatorReconciles:
      groupedAbsence === base.absenceClaims && groupedNear === base.absenceClaimsWithNearEntry,
    bySearchedKey,
    foldCounterfactual: {
      canonicalization: { id: CANONICALIZATION.id, version: CANONICALIZATION.version },
      rowsChecked: checked,
      rawNearRows,
      canonicalNearRows,
      rowsThatWouldMove: moved,
      rule:
        "Same pinned near scope measured on raw key vs raw entries, and on the cg-x402-txkey-canon/1 canonical key vs cg-x402-txkey-canon/1 canonical entries; identity binding unchanged.",
    },
    audienceNote:
      "Near-entry ids are printed per case to the party who supplied the search key only. This summary carries counts, the searched-key digest per group and the pinned scope; it carries no raw search key.",
  };
}

export function publicReport(report) {
  return publicReportV03(report);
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

export { canonicalJson, canonicalizeTxKey, gradeLegacyRow, isEditDistanceOne, packetDigest };

function main(argv) {
  const idx = argv.indexOf("--packet");
  const packetPath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!packetPath) {
    process.stderr.write("usage: resign-evidence-v04.mjs --packet <path>\n");
    process.exitCode = 2;
    return;
  }
  let packet;
  try {
    packet = JSON.parse(readFileSync(packetPath, "utf8"));
  } catch (err) {
    process.stderr.write(
      "resign-evidence-v04: cannot read packet: " + (err && err.message ? err.message : err) + "\n",
    );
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
