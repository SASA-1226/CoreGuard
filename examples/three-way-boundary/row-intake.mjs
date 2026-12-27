#!/usr/bin/env node
/**
 * Boundary row intake gate: CG-BOUNDARY-ROW-INTAKE/1.
 *
 * Receiving lane for participant rows offered in agentic-commerce-protocol#329
 * comment 8095329132: Hedera-shape mirror-verified settlement receipts graded
 * against the boundary matrix, each row annotated native-to-the-rail or
 * divergence, pinned by digest, credited to the vector author and the
 * cross-check runner separately, with settled, delivered and accepted as
 * separate states, recorded non-zero exits kept with their reason, and
 * disagreements published beside matches.
 *
 * What it enforces in code (named issues, never prose):
 *   - native VAR/1 fixture status is reserved to CoreGuard rows; a
 *     non-CoreGuard row claiming it fails by name
 *   - non-CoreGuard annotations must state "not a native VAR/1 fixture" and
 *     exclude hosted gates, independent clocks, delivery and acceptance
 *   - settled, delivered and accepted are separate state columns; an unproven
 *     state carrying evidence fails, a proven state without evidence fails
 *   - pinned rows recompute tree_sha256 from the manifest alone
 *     (sha256 over sorted "<file sha256>  <path>\n" lines)
 *   - credits are split: vector_author and crosscheck_runner, both named
 *   - checks carry exit_code, expected_exit, cases, summary and reason; a
 *     non-zero exit needs a printed reason and summary RECORDED, and a green
 *     summary over failed cases fails
 *   - outcome match carries no disagreements; outcome divergence_observed
 *     carries at least one published disagreement with distinct verifiers
 *
 * Sample rows in spec/boundary-row-intake-v0.1.json are illustrative samples
 * of the shape, not participant data. No participant code is run and no
 * network call is made. VERIFIED != SAFE; PASS != SAFE.
 *
 * Usage: node examples/three-way-boundary/row-intake.mjs [--rows <path>] [--json]
 * Exit: 0 PASS, 1 issues, 2 usage/read error.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ISSUE_CODES, ISSUE_CODES_APPENDIX } from "./row-intake-codes.mjs";

export { ISSUE_CODES, ISSUE_CODES_APPENDIX };

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO = path.join(HERE, "..", "..");
export const PACKET_REL = "spec/boundary-row-intake-v0.1.json";
export const PACKET_PATH = path.join(REPO, PACKET_REL);
export const INTAKE_SPEC = "CG-BOUNDARY-ROW-INTAKE/1";
export const SOURCE_COMMENT = "8095329132";
export const LAYERS = Object.freeze(["offline_signature_integrity", "rail_settlement_observation"]);
export const EVIDENCE_KINDS = Object.freeze([
  "native_var1_fixture",
  "native_settlement_receipt_evidence",
  "verifier_divergence_evidence",
]);
export const STATE_KEYS = Object.freeze(["settled", "delivered", "accepted"]);
export const BOUNDARY =
  "Intake gate for participant-supplied boundary rows. Sample rows are illustrative and are not participant data. Native VAR/1 fixture status is reserved to CoreGuard rows; settlement receipts and divergence evidence stay annotated, state-separated (settled, delivered and accepted are separate states), credited to vector author and cross-check runner separately, and pinned by digest. No participant code is run and no network call is made. VERIFIED != SAFE; PASS != SAFE.";

const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const NOT_NATIVE_RE = /not a native VAR\/1 fixture/i;
const STATE_SEPARATION_RE = /settled, delivered and accepted are separate states/i;
const STATE_READ_RE = /not read as proving/i;
const DOES_NOT_COVER_TOKENS = Object.freeze([
  ["native_var1", /native VAR\/1/i],
  ["hosted_gate", /hosted gate/i],
  ["independent_clock", /independent clock/i],
  ["delivery", /delivery/i],
  ["acceptance", /acceptance/i],
]);
const CHECK_SUMMARIES = Object.freeze(["PASS", "RECORDED", "FAIL"]);

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function posixPath(p) {
  return String(p).replace(/\\/g, "/");
}

/**
 * Same digest rule as the credit checkers: sha256 over sorted
 * "<file sha256>  <path>\n" lines. Recomputable from the manifest alone.
 */
export function manifestDigest(entries) {
  const sorted = [...entries]
    .map((e) => ({ path: posixPath(e.path), sha256: String(e.sha256) }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const manifest = sorted.map((e) => `${e.sha256}  ${e.path}\n`).join("");
  return { files: sorted.length, filePaths: sorted.map((e) => e.path), digest: sha256Hex(Buffer.from(manifest, "utf8")) };
}

/**
 * Determinism self-test: for every sample row, recompute tree_sha256 from the
 * manifest alone and assert it equals the pinned value (and the file count).
 * Runs on every invocation, including --rows, so the property is visible on
 * every run rather than only documented.
 */
export function selfTestSamplePacket(packet) {
  const issues = [];
  const checks = [];
  if (!isObject(packet)) {
    return {
      ok: false,
      rows_checked: 0,
      rows_matched: 0,
      recomputed_from_manifest_alone: true,
      checks,
      issues: ["SELF_TEST_SAMPLE_PACKET_INVALID"],
    };
  }
  const samples = Array.isArray(packet.sample_rows) ? packet.sample_rows : [];
  if (samples.length === 0) issues.push("SELF_TEST_SAMPLE_ROWS_MISSING");
  for (let i = 0; i < samples.length; i += 1) {
    const row = samples[i];
    const label = isObject(row) && nonEmpty(row.id) ? row.id : `row-${i}`;
    const pinned = isObject(row) && isObject(row.pinned) ? row.pinned : null;
    const manifest = pinned && Array.isArray(pinned.manifest) ? pinned.manifest : null;
    if (!pinned || !validManifest(manifest)) {
      issues.push(`SELF_TEST_SAMPLE_MANIFEST_INVALID:${label}`);
      checks.push({ row_id: label, ok: false, recomputed_from_manifest_alone: true, reason: "manifest_invalid" });
      continue;
    }
    const computed = manifestDigest(manifest);
    const digestOk = computed.digest === pinned.tree_sha256;
    const filesOk = computed.files === pinned.tree_files;
    if (!digestOk) issues.push(`SELF_TEST_SAMPLE_DIGEST_MISMATCH:${label}`);
    if (!filesOk) issues.push(`SELF_TEST_SAMPLE_FILES_MISMATCH:${label}`);
    checks.push({
      row_id: label,
      ok: digestOk && filesOk,
      recomputed_from_manifest_alone: true,
      computed_tree_sha256: computed.digest,
      pinned_tree_sha256: typeof pinned.tree_sha256 === "string" ? pinned.tree_sha256 : null,
      computed_tree_files: computed.files,
      pinned_tree_files: Number.isInteger(pinned.tree_files) ? pinned.tree_files : null,
      digest_ok: digestOk,
      files_ok: filesOk,
    });
  }
  const matched = checks.filter((c) => c.ok).length;
  return {
    ok: issues.length === 0 && checks.length > 0 && matched === checks.length,
    rows_checked: checks.length,
    rows_matched: matched,
    recomputed_from_manifest_alone: true,
    checks,
    issues,
  };
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
}

function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}

function validManifest(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return false;
  const seen = new Set();
  for (const entry of entries) {
    if (!isObject(entry) || !nonEmpty(entry.path) || typeof entry.sha256 !== "string" || !HEX64.test(entry.sha256)) return false;
    const p = posixPath(entry.path);
    if (seen.has(p)) return false;
    seen.add(p);
  }
  return true;
}

/** Check one row array. Returns named issues; [] means the rows pass. */
export function checkRows(rows) {
  const issues = [];
  if (!Array.isArray(rows)) return ["ROWS_NOT_ARRAY"];
  const ids = new Set();
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    const label = isObject(row) && nonEmpty(row.id) ? row.id : `row-${i}`;
    if (!isObject(row)) {
      issues.push(`ROW_NOT_OBJECT:${label}`);
      continue;
    }
    if (!nonEmpty(row.id)) issues.push(`ROW_ID_MISSING:${label}`);
    else if (ids.has(row.id)) issues.push(`DUPLICATE_ROW_ID:${row.id}`);
    else ids.add(row.id);

    if (!nonEmpty(row.participant)) issues.push(`PARTICIPANT_INVALID:${label}`);
    const participant = nonEmpty(row.participant) ? row.participant : null;
    const layerOk = LAYERS.includes(row.layer);
    if (!layerOk) issues.push(`ROW_LAYER_INVALID:${label}`);
    if (row.feeds !== "three_way_boundary_tests") issues.push(`ROW_FEEDS_MISMATCH:${label}`);
    const kindOk = EVIDENCE_KINDS.includes(row.evidence_kind);
    if (!kindOk) issues.push(`ROW_EVIDENCE_KIND_INVALID:${label}`);
    if (typeof row.native_var1_fixture !== "boolean") issues.push(`NATIVE_VAR1_FLAG_INVALID:${label}`);

    if (row.native_var1_fixture === true) {
      if (participant !== "coreguard") issues.push(`PARTICIPANT_CLAIMS_NATIVE_VAR1:${label}`);
      if (row.evidence_kind !== "native_var1_fixture") issues.push(`EVIDENCE_KIND_NATIVE_MISMATCH:${label}`);
      if (row.layer !== "offline_signature_integrity") issues.push(`NATIVE_LAYER_INVALID:${label}`);
    }
    if (row.evidence_kind === "native_var1_fixture") {
      if (row.native_var1_fixture !== true) issues.push(`NATIVE_KIND_FLAG_MISMATCH:${label}`);
      if (participant !== "coreguard") issues.push(`NON_CORE_GUARD_NATIVE_VAR1_KIND:${label}`);
    }
    if (row.evidence_kind === "native_settlement_receipt_evidence") {
      if (row.layer !== "rail_settlement_observation") issues.push(`SETTLEMENT_ROW_LAYER_INVALID:${label}`);
    }
    if (row.layer === "rail_settlement_observation" && row.evidence_kind !== "native_settlement_receipt_evidence") {
      issues.push(`RAIL_LAYER_EVIDENCE_KIND_INVALID:${label}`);
    }
    if (row.evidence_kind === "verifier_divergence_evidence" && row.layer !== "offline_signature_integrity") {
      issues.push(`DIVERGENCE_ROW_LAYER_INVALID:${label}`);
    }

    if (!nonEmpty(row.annotation)) issues.push(`ANNOTATION_MISSING:${label}`);
    else if (participant !== "coreguard" && !NOT_NATIVE_RE.test(row.annotation)) issues.push(`ANNOTATION_MISSING_NOT_NATIVE_VAR1:${label}`);
    const dnc = Array.isArray(row.does_not_cover) ? row.does_not_cover.filter((s) => typeof s === "string") : [];
    if (!Array.isArray(row.does_not_cover) || dnc.length === 0) issues.push(`DOES_NOT_COVER_MISSING:${label}`);
    else {
      for (const [token, re] of DOES_NOT_COVER_TOKENS) {
        if (!dnc.some((s) => re.test(s))) issues.push(`DOES_NOT_COVER_TOKEN_MISSING:${label}:${token}`);
      }
    }
    if (!nonEmpty(row.replay)) issues.push(`REPLAY_MISSING:${label}`);

    // State columns: settled, delivered and accepted are separate.
    const states = isObject(row.states) ? row.states : null;
    if (!states) issues.push(`STATES_MISSING:${label}`);
    else {
      for (const key of Object.keys(states)) {
        if (!STATE_KEYS.includes(key)) issues.push(`STATE_UNKNOWN:${label}:${key}`);
      }
      for (const key of STATE_KEYS) {
        const entry = states[key];
        if (!isObject(entry)) {
          issues.push(`STATE_MISSING:${label}:${key}`);
          continue;
        }
        if (typeof entry.proven !== "boolean") {
          issues.push(`STATE_PROVEN_INVALID:${label}:${key}`);
          continue;
        }
        const hasKind = nonEmpty(entry.evidence_kind);
        const hasRef = nonEmpty(entry.evidence_ref);
        if (entry.proven && (!hasKind || !hasRef)) issues.push(`PROVEN_STATE_WITHOUT_EVIDENCE:${label}:${key}`);
        if (!entry.proven && (entry.evidence_kind !== null && entry.evidence_kind !== undefined || entry.evidence_ref !== null && entry.evidence_ref !== undefined)) {
          issues.push(`UNPROVEN_STATE_HAS_EVIDENCE:${label}:${key}`);
        }
      }
    }
    if (
      !nonEmpty(row.state_separation) ||
      !STATE_SEPARATION_RE.test(row.state_separation) ||
      !STATE_READ_RE.test(row.state_separation)
    ) {
      issues.push(`STATE_SEPARATION_MISSING:${label}`);
    }
    if (states) {
      if (row.evidence_kind === "verifier_divergence_evidence") {
        for (const key of STATE_KEYS) {
          if (states[key] && states[key].proven === true) issues.push(`DIVERGENCE_ROW_PROVES_STATE:${label}:${key}`);
        }
      }
      if (row.evidence_kind === "native_settlement_receipt_evidence") {
        if (!states.settled || states.settled.proven !== true) issues.push(`SETTLEMENT_ROW_SETTLED_NOT_PROVEN:${label}`);
        for (const key of ["delivered", "accepted"]) {
          if (states[key] && states[key].proven === true) {
            const code = key === "delivered" ? "SETTLEMENT_ROW_PROVES_DELIVERED" : "SETTLEMENT_ROW_PROVES_ACCEPTED";
            issues.push(`${code}:${label}`);
          }
        }
      }
    }

    // Pinned rows: digest recomputed from the manifest alone.
    const pinned = isObject(row.pinned) ? row.pinned : null;
    if (!pinned) issues.push(`PIN_FIELD_INVALID:${label}:pinned`);
    else {
      if (!nonEmpty(pinned.repo)) issues.push(`PIN_FIELD_INVALID:${label}:repo`);
      if (!nonEmpty(pinned.path)) issues.push(`PIN_FIELD_INVALID:${label}:path`);
      if (typeof pinned.commit !== "string" || !HEX40.test(pinned.commit)) issues.push(`PIN_COMMIT_INVALID:${label}`);
      if (!Number.isInteger(pinned.tree_files) || pinned.tree_files < 1) issues.push(`PIN_FIELD_INVALID:${label}:tree_files`);
      if (typeof pinned.tree_sha256 !== "string" || !HEX64.test(pinned.tree_sha256)) issues.push(`PIN_FIELD_INVALID:${label}:tree_sha256`);
      const manifest = pinned.manifest;
      if (!Array.isArray(manifest) || manifest.length === 0) issues.push(`MANIFEST_MISSING:${label}`);
      else if (!validManifest(manifest)) {
        const seen = new Set();
        for (const entry of manifest) {
          if (!isObject(entry) || !nonEmpty(entry.path) || typeof entry.sha256 !== "string" || !HEX64.test(entry.sha256)) {
            issues.push(`MANIFEST_ENTRY_INVALID:${label}`);
            continue;
          }
          const p = posixPath(entry.path);
          if (seen.has(p)) issues.push(`MANIFEST_DUPLICATE_PATH:${label}:${p}`);
          seen.add(p);
        }
      } else {
        const computed = manifestDigest(manifest);
        if (Number.isInteger(pinned.tree_files) && computed.files !== pinned.tree_files) issues.push(`MANIFEST_COUNT_MISMATCH:${label}`);
        if (typeof pinned.tree_sha256 === "string" && HEX64.test(pinned.tree_sha256) && computed.digest !== pinned.tree_sha256) {
          issues.push(`ROW_TREE_DIGEST_MISMATCH:${label}`);
        }
      }
    }

    // Split credits: vector author and cross-check runner, both named.
    const credits = isObject(row.credits) ? row.credits : null;
    if (Object.prototype.hasOwnProperty.call(row, "credit") || (credits && Object.prototype.hasOwnProperty.call(credits, "combined"))) {
      issues.push(`CREDIT_NOT_SPLIT:${label}`);
    }
    if (!credits) issues.push(`CREDIT_NOT_SPLIT:${label}`);
    else {
      for (const role of ["vector_author", "crosscheck_runner"]) {
        const c = credits[role];
        if (!isObject(c)) {
          issues.push(`CREDIT_SPLIT_MISSING:${label}:${role}`);
          continue;
        }
        if (!nonEmpty(c.name)) issues.push(`CREDIT_FIELD_MISSING:${label}:${role}:name`);
        if (!nonEmpty(c.source)) issues.push(`CREDIT_FIELD_MISSING:${label}:${role}:source`);
      }
    }

    // Checker results: recorded exits keep their reason; no green over failures.
    const checks = row.checks;
    if (!Array.isArray(checks) || checks.length === 0) issues.push(`CHECKS_MISSING:${label}`);
    else {
      for (let j = 0; j < checks.length; j += 1) {
        const check = checks[j];
        const cname = isObject(check) && nonEmpty(check.name) ? check.name : `check-${j}`;
        if (!isObject(check) || !nonEmpty(check.name) || !nonEmpty(check.command) || typeof check.reason !== "string") {
          issues.push(`CHECK_ENTRY_INVALID:${label}:${cname}`);
          continue;
        }
        const ints = ["exit_code", "expected_exit", "cases_passed", "cases_failed"];
        let intsOk = true;
        for (const f of ints) {
          if (!Number.isInteger(check[f]) || check[f] < 0) intsOk = false;
        }
        if (!intsOk) issues.push(`CHECK_FIELD_INVALID:${label}:${cname}`);
        if (!CHECK_SUMMARIES.includes(check.summary)) issues.push(`CHECK_SUMMARY_INVALID:${label}:${cname}`);
        if (!intsOk) continue;
        if (check.exit_code !== check.expected_exit) issues.push(`CHECK_EXIT_MISMATCH:${label}:${cname}`);
        if (check.exit_code !== 0 && check.reason.trim().length === 0) issues.push(`RECORDED_EXIT_REASON_MISSING:${label}:${cname}`);
        if (check.cases_failed > 0 && check.summary === "PASS") issues.push(`GREEN_SUMMARY_OVER_FAILURE:${label}:${cname}`);
        if (check.exit_code !== check.expected_exit) {
          if (check.summary !== "FAIL") issues.push(`CHECK_SUMMARY_INVALID:${label}:${cname}`);
        } else if (check.exit_code !== 0) {
          if (check.summary !== "RECORDED") issues.push(`RECORDED_EXIT_NOT_RECORDED:${label}:${cname}`);
        } else if (check.cases_failed === 0 && check.summary !== "PASS") {
          issues.push(`CHECK_SUMMARY_INVALID:${label}:${cname}`);
        } else if (check.cases_failed > 0 && check.summary === "RECORDED" && check.reason.trim().length === 0) {
          issues.push(`RECORDED_EXIT_REASON_MISSING:${label}:${cname}`);
        }
      }
    }

    // Outcome and disagreements published beside matches.
    const outcomeOk = row.outcome === "match" || row.outcome === "divergence_observed";
    if (!outcomeOk) issues.push(`OUTCOME_INVALID:${label}`);
    const disagreements = row.disagreements;
    if (!Array.isArray(disagreements)) issues.push(`DISAGREEMENTS_NOT_ARRAY:${label}`);
    else {
      if (outcomeOk && row.outcome === "divergence_observed" && disagreements.length === 0) issues.push(`DISAGREEMENT_NOT_PUBLISHED:${label}`);
      if (outcomeOk && row.outcome === "match" && disagreements.length > 0) issues.push(`MATCH_ROW_HAS_DISAGREEMENT:${label}`);
      for (let j = 0; j < disagreements.length; j += 1) {
        const d = disagreements[j];
        const cid = isObject(d) && nonEmpty(d.case_id) ? d.case_id : `disagreement-${j}`;
        if (
          !isObject(d) ||
          !nonEmpty(d.case_id) ||
          !nonEmpty(d.verifier_a) ||
          !nonEmpty(d.verifier_b) ||
          typeof d.published !== "boolean" ||
          !Object.prototype.hasOwnProperty.call(d, "expected") ||
          !Object.prototype.hasOwnProperty.call(d, "observed")
        ) {
          issues.push(`DISAGREEMENT_ENTRY_INVALID:${label}:${cid}`);
          continue;
        }
        if (d.published !== true) issues.push(`DISAGREEMENT_UNPUBLISHED:${label}:${cid}`);
        if (canonical(d.expected) === canonical(d.observed)) issues.push(`DISAGREEMENT_NOT_A_DIFFERENCE:${label}:${cid}`);
        if (d.verifier_a === d.verifier_b) issues.push(`DISAGREEMENT_VERIFIERS_NOT_DISTINCT:${label}:${cid}`);
      }
    }
  }
  return issues;
}

/** Check the intake packet itself and its illustrative sample rows. */
export function checkIntakePacket(packet) {
  const issues = [];
  if (!isObject(packet)) return ["PACKET_NOT_OBJECT"];
  if (packet.spec !== INTAKE_SPEC) issues.push("PACKET_SPEC_MISMATCH");
  if (typeof packet.source_thread !== "string" || !packet.source_thread.includes(SOURCE_COMMENT)) issues.push("PACKET_SOURCE_MISSING");
  if (typeof packet.status !== "string" || !/illustrative/i.test(packet.status)) issues.push("PACKET_STATUS_NOT_ILLUSTRATIVE");
  if (JSON.stringify(packet.allowed_layers) !== JSON.stringify([...LAYERS])) issues.push("PACKET_LAYERS_MISMATCH");
  if (JSON.stringify(packet.allowed_evidence_kinds) !== JSON.stringify([...EVIDENCE_KINDS])) issues.push("PACKET_EVIDENCE_KINDS_MISMATCH");
  if (JSON.stringify(packet.state_keys) !== JSON.stringify([...STATE_KEYS])) issues.push("PACKET_STATE_KEYS_MISMATCH");
  const rules = Array.isArray(packet.rules) ? packet.rules.join("\n") : "";
  if (!rules) issues.push("PACKET_RULES_MISSING");
  else {
    if (!/native VAR\/1 fixture status is reserved to CoreGuard/i.test(rules)) issues.push("PACKET_RULE_NATIVE_STATUS_MISSING");
    if (!/recorded non-zero exit/i.test(rules)) issues.push("PACKET_RULE_RECORDED_EXIT_MISSING");
    if (!/settled, delivered and accepted are separate states/i.test(rules)) issues.push("PACKET_RULE_STATE_SEPARATION_MISSING");
    if (!/vector_author.*crosscheck_runner|crosscheck_runner.*vector_author/i.test(rules)) issues.push("PACKET_RULE_CREDIT_SPLIT_MISSING");
    if (!/disagreements? (is|are) published beside matches|published beside matches/i.test(rules)) issues.push("PACKET_RULE_DISAGREEMENTS_MISSING");
  }
  const samples = packet.sample_rows;
  if (!Array.isArray(samples) || samples.length === 0) issues.push("SAMPLE_ROWS_MISSING");
  else {
    for (let i = 0; i < samples.length; i += 1) {
      const row = samples[i];
      const label = isObject(row) && nonEmpty(row.id) ? row.id : `row-${i}`;
      if (!isObject(row) || row.sample !== true) issues.push(`SAMPLE_ROW_NOT_LABELLED:${label}`);
      if (isObject(row) && typeof row.participant === "string" && !/illustrative/i.test(row.participant)) issues.push(`SAMPLE_PARTICIPANT_NOT_ILLUSTRATIVE:${label}`);
    }
    issues.push(...checkRows(samples));
  }
  return issues;
}

/** Summarize rows for the report (no derivation that hides an issue). */
export function summarize(rows) {
  const list = Array.isArray(rows) ? rows.filter(isObject) : [];
  const byLayer = {};
  const byKind = {};
  const proven = { settled: 0, delivered: 0, accepted: 0 };
  const nativeRows = [];
  let matches = 0;
  let divergenceRows = 0;
  let publishedDisagreements = 0;
  let recordedExits = 0;
  for (const row of list) {
    if (nonEmpty(row.layer)) byLayer[row.layer] = (byLayer[row.layer] ?? 0) + 1;
    if (nonEmpty(row.evidence_kind)) byKind[row.evidence_kind] = (byKind[row.evidence_kind] ?? 0) + 1;
    if (row.native_var1_fixture === true) nativeRows.push(row.id ?? "?");
    if (row.outcome === "match") matches += 1;
    if (row.outcome === "divergence_observed") divergenceRows += 1;
    if (Array.isArray(row.disagreements)) publishedDisagreements += row.disagreements.filter((d) => isObject(d) && d.published === true).length;
    if (Array.isArray(row.checks)) {
      recordedExits += row.checks.filter((c) => isObject(c) && Number.isInteger(c.exit_code) && c.exit_code !== 0 && c.exit_code === c.expected_exit && c.summary === "RECORDED").length;
    }
    if (isObject(row.states)) {
      for (const key of STATE_KEYS) if (isObject(row.states[key]) && row.states[key].proven === true) proven[key] += 1;
    }
  }
  return {
    rows: list.length,
    by_layer: byLayer,
    by_evidence_kind: byKind,
    native_var1_rows: nativeRows,
    native_var1_rows_outside_coreguard: list.filter((r) => r.native_var1_fixture === true && r.participant !== "coreguard").length,
    settlement_receipt_rows: byKind.native_settlement_receipt_evidence ?? 0,
    divergence_rows: byKind.verifier_divergence_evidence ?? 0,
    matches,
    divergence_observed_rows: divergenceRows,
    disagreements_published: publishedDisagreements,
    recorded_exits: recordedExits,
    proven_states: proven,
  };
}

function provenance(rows) {
  return (Array.isArray(rows) ? rows.filter(isObject) : []).map((row) => ({
    id: row.id ?? null,
    sample: row.sample === true,
    participant: row.participant ?? null,
    layer: row.layer ?? null,
    evidence_kind: row.evidence_kind ?? null,
    native_var1_fixture: row.native_var1_fixture === true,
    outcome: row.outcome ?? null,
    proven_states: isObject(row.states) ? STATE_KEYS.filter((k) => isObject(row.states[k]) && row.states[k].proven === true) : [],
    tree_sha256: isObject(row.pinned) ? row.pinned.tree_sha256 ?? null : null,
    credits: isObject(row.credits)
      ? {
          vector_author: isObject(row.credits.vector_author) ? row.credits.vector_author.name ?? null : null,
          crosscheck_runner: isObject(row.credits.crosscheck_runner) ? row.credits.crosscheck_runner.name ?? null : null,
        }
      : null,
    disagreements: Array.isArray(row.disagreements) ? row.disagreements.length : null,
    checks:
      Array.isArray(row.checks) && row.checks.every(isObject)
        ? row.checks.map((c) => ({
            name: c.name ?? null,
            exit_code: c.exit_code ?? null,
            expected_exit: c.expected_exit ?? null,
            summary: c.summary ?? null,
            reason: c.reason ?? null,
          }))
        : [],
  }));
}

function readRowsFile(file) {
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  if (Array.isArray(parsed)) return parsed;
  if (isObject(parsed) && Array.isArray(parsed.rows)) return parsed.rows;
  if (isObject(parsed) && Array.isArray(parsed.sample_rows)) return parsed.sample_rows;
  return null;
}

function usage() {
  process.stderr.write("usage: row-intake.mjs [--rows <path>] [--json] [--codes]\n");
  return 2;
}

function main(argv) {
  let json = false;
  let codesMode = false;
  let rowsPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") json = true;
    else if (arg === "--codes") codesMode = true;
    else if (arg === "--rows") {
      rowsPath = argv[i + 1] ? path.resolve(argv[i + 1]) : null;
      i += 1;
      if (!rowsPath) return usage();
    } else return usage();
  }
  if (codesMode) {
    if (json) {
      process.stdout.write(
        JSON.stringify(
          {
            appendix: ISSUE_CODES_APPENDIX,
            count: ISSUE_CODES.length,
            codes: ISSUE_CODES,
            boundary: BOUNDARY,
          },
          null,
          2,
        ) + "\n",
      );
    } else {
      for (const c of ISSUE_CODES) process.stdout.write(`${c.code} [${c.scope}] ${c.meaning}\n`);
    }
    return 0;
  }

  let samplePacket = null;
  try {
    samplePacket = JSON.parse(fs.readFileSync(PACKET_PATH, "utf8"));
  } catch {
    samplePacket = null;
  }
  const selfTest = selfTestSamplePacket(samplePacket);

  let issues;
  let rows;
  let packet = null;
  const source = rowsPath ? rowsPath : PACKET_PATH;
  try {
    if (rowsPath) {
      rows = readRowsFile(rowsPath);
      if (rows === null) {
        process.stderr.write("row-intake: --rows must hold an array, or an object with rows[]/sample_rows[]\n");
        return 2;
      }
      issues = [...selfTest.issues, ...checkRows(rows)];
    } else {
      if (samplePacket === null) {
        process.stderr.write("row-intake: cannot read input: sample packet unreadable\n");
        return 2;
      }
      packet = samplePacket;
      rows = Array.isArray(packet.sample_rows) ? packet.sample_rows : [];
      issues = [...selfTest.issues, ...checkIntakePacket(packet)];
    }
  } catch (error) {
    process.stderr.write("row-intake: cannot read input: " + error.message + "\n");
    return 2;
  }
  const counts = summarize(rows);
  const result = {
    ok: issues.length === 0,
    spec: INTAKE_SPEC,
    source: rowsPath ? "external_rows" : PACKET_REL,
    sample_rows: rowsPath ? null : true,
    issues,
    counts,
    self_test: selfTest,
    rows: provenance(rows),
    boundary: BOUNDARY,
  };
  if (json) process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else {
    process.stdout.write(
      "BOUNDARY-ROW-INTAKE: " + (result.ok ? "PASS" : "FAIL") + "\n" +
        "  rows: " + counts.rows + " (layers: " + Object.entries(counts.by_layer).map(([k, v]) => k + "=" + v).join(", ") + ")\n" +
        "  evidence: " + Object.entries(counts.by_evidence_kind).map(([k, v]) => k + "=" + v).join(", ") +
        "; native VAR/1 fixture rows: " + counts.native_var1_rows.length + " (outside CoreGuard: " + counts.native_var1_rows_outside_coreguard + ")\n" +
        "  states proven: settled=" + counts.proven_states.settled + ", delivered=" + counts.proven_states.delivered + ", accepted=" + counts.proven_states.accepted + "\n" +
        "  matches: " + counts.matches + ", divergence rows: " + counts.divergence_observed_rows + ", published disagreements: " + counts.disagreements_published + ", recorded non-zero exits: " + counts.recorded_exits + "\n" +
        "  self-test: sample packet manifest-only tree_sha256 " + (selfTest.ok ? "PASS" : "FAIL") + " (" + selfTest.rows_matched + "/" + selfTest.rows_checked + " rows matched pinned digest, recomputed from manifest alone)\n" +
        (rowsPath ? "  source: external rows (participant data not labelled illustrative)\n" : "  source: illustrative sample rows only (not participant data)\n") +
        (result.ok ? "" : "  issues: " + issues.join("; ") + "\n"),
    );
  }
  return result.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
