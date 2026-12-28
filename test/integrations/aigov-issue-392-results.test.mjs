import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const RESULTS = JSON.parse(
  readFileSync(join(REPO, "examples", "aigov-issue-392", "mutation-results.json"), "utf8"),
);
const SCRIPT = readFileSync(
  join(REPO, "examples", "aigov-issue-392", "run_verifier_mutations.py"),
  "utf8",
);
const BY_CASE = new Map(RESULTS.cases.map((row) => [row.case, row]));

test("aigov issue #392: pinned mutation report has 22 deterministic cases and exact assigned-case result", () => {
  assert.equal(RESULTS.schema, "coreguard.aigov-issue-392.verifier-mutations.v1");
  assert.equal(RESULTS.target_repo, "AIGovDev/aigov-core");
  assert.equal(RESULTS.target_revision, "a088a33dbfdc5c4125a034b6b35bd9bee056486d");
  assert.equal(RESULTS.target_working_tree_dirty, false);
  assert.equal(RESULTS.verifier.sha256, "1764ddf8bc59a06b9513851c976fb95966e5a16f703f0123727f7d4cca0c97b4");
  assert.equal(RESULTS.fixture.sha256, "bd730afc2b30a5e5636c45dd6e96f81e13b0281f625b17a51b7900ae54b8d4bf");
  assert.equal(RESULTS.trust.sha256, "432ef528dce929af045a8e659307f55169b2a996b1a11f57370a60f7865bce8c");
  assert.equal(RESULTS.case_count, 22);
  assert.equal(RESULTS.cases.length, 22);
  assert.equal(RESULTS.all_expected, true);
  assert.equal(RESULTS.environment.timeout_seconds_per_case, 10);
  assert.equal(RESULTS.environment.network, "not used");
  assert.ok(RESULTS.boundary.includes("public synthetic demo bundle"));
  for (const row of RESULTS.cases) {
    assert.equal(row.matches_expected, true, row.case);
    assert.equal(row.timed_out, false, row.case);
  }

  const intact = BY_CASE.get("intact");
  assert.equal(intact.exit_code, 0);
  assert.equal(intact.result.overall_status, "success");
  assert.deepEqual(intact.result.failures, []);
  assert.equal(intact.result.run_id, "demo-signed-export");
  assert.equal(intact.result.bundle_schema_version, "aigov.audit_export_bundle.v1");
  assert.equal(intact.result.signature_issuer_id, "aigov-export-signer");
  assert.equal(intact.zip_bytes, 3712);
  assert.equal(intact.zip_entries, 4);

  const missing = BY_CASE.get("missing_manifest");
  assert.equal(missing.exit_code, 1);
  assert.equal(missing.zip_bytes, 1168);
  assert.equal(missing.zip_entries, 3);
  assert.equal(missing.uncompressed_bytes, 2188);
  assert.equal(missing.zip_sha256, "0e52700aacb39efc9e987ea30127b18901d402bcf1047093b7702b278429dca2");
  assert.equal(missing.result.overall_status, "incomplete_manifest");
  assert.deepEqual(missing.result.failures, [
    {
      code: "manifest_missing",
      message: "missing required file manifest.json",
      stage: "manifest",
    },
  ]);
  for (const key of [
    "all_evidence_references_resolve",
    "all_manifest_hashes_match",
    "canonical_bundle_digest_verified",
    "manifest_complete",
    "replay_validation_passed",
    "schema_version_supported",
    "signature_verified",
    "unsigned_dependency_detected",
  ]) {
    assert.equal(missing.result[key], false, key);
  }
  for (const key of ["run_id", "bundle_schema_version", "signature_issuer_id", "export_schema_version"]) {
    assert.equal(Object.prototype.hasOwnProperty.call(missing.result, key), false, key);
  }
});

test("aigov issue #392: malformed manifest and ZIP failure modes are recorded without crash or secret echo", () => {
  for (const name of ["manifest_invalid_json", "manifest_empty", "manifest_json_array", "manifest_missing_run_id"]) {
    const row = BY_CASE.get(name);
    assert.equal(row.exit_code, 1, name);
    assert.equal(row.result.overall_status, "signature_invalid", name);
    assert.deepEqual(row.failure_codes, ["manifest_parse_error"], name);
  }
  const wrongSchema = BY_CASE.get("manifest_wrong_schema_version");
  assert.equal(wrongSchema.exit_code, 1);
  assert.equal(wrongSchema.result.overall_status, "unsupported_schema_version");
  assert.deepEqual(wrongSchema.failure_codes, [
    "unsupported_bundle_schema",
    "canonical_bundle_digest_mismatch",
  ]);
  for (const name of ["zip_truncated", "zip_not_a_zip"]) {
    const row = BY_CASE.get(name);
    assert.equal(row.exit_code, 1, name);
    assert.equal(row.result.overall_status, "signature_invalid", name);
    assert.deepEqual(row.failure_codes, ["zip_invalid"], name);
    assert.deepEqual(row.failure_stages, ["bundle"], name);
  }
  for (const name of ["manifest_secret_sentinel_unknown_field", "manifest_secret_sentinel_in_invalid_json"]) {
    const row = BY_CASE.get(name);
    assert.equal(row.sentinel_probe, true, name);
    assert.equal(row.sentinel_echoed, false, name);
  }
  assert.ok(SCRIPT.includes("CG_ISSUE_392_SENTINEL_DO_NOT_LOG"));
  assert.ok(SCRIPT.includes("missing_manifest"));
  assert.ok(SCRIPT.includes("extra_8mb_unlisted_entry"));
});

test("aigov issue #392: hardening findings are pinned as observed outcomes, not silently dropped", () => {
  const nested = BY_CASE.get("manifest_nested_100000");
  assert.equal(nested.exit_code, 0);
  assert.equal(nested.result.overall_status, "success");
  assert.equal(nested.zip_bytes, 1987);
  assert.equal(nested.zip_entries, 4);

  const bigField = BY_CASE.get("manifest_1mb_unknown_field");
  assert.equal(bigField.exit_code, 0);
  assert.equal(bigField.result.overall_status, "success");
  assert.ok(bigField.uncompressed_bytes > 1024 * 1024);

  const duplicateValidLast = BY_CASE.get("duplicate_manifest_valid_last");
  assert.equal(duplicateValidLast.exit_code, 0);
  assert.equal(duplicateValidLast.zip_entries, 5);
  assert.equal(duplicateValidLast.result.overall_status, "success");
  const duplicateInvalidLast = BY_CASE.get("duplicate_manifest_invalid_last");
  assert.equal(duplicateInvalidLast.exit_code, 1);
  assert.deepEqual(duplicateInvalidLast.failure_codes, ["manifest_parse_error"]);

  const dotslash = BY_CASE.get("dotslash_manifest");
  assert.equal(dotslash.exit_code, 0);
  assert.equal(dotslash.result.overall_status, "success");
  const traversal = BY_CASE.get("traversal_manifest");
  assert.equal(traversal.exit_code, 1);
  assert.deepEqual(traversal.failure_codes, ["manifest_missing"]);

  const extra8mb = BY_CASE.get("extra_8mb_unlisted_entry");
  assert.equal(extra8mb.exit_code, 0);
  assert.equal(extra8mb.result.overall_status, "success");
  assert.equal(extra8mb.zip_bytes, 9958);
  assert.equal(extra8mb.zip_entries, 5);
  assert.equal(extra8mb.uncompressed_bytes, 8391852);

  const extra1000 = BY_CASE.get("extra_1000_unlisted_entries");
  assert.equal(extra1000.exit_code, 0);
  assert.equal(extra1000.result.overall_status, "success");
  assert.equal(extra1000.zip_entries, 1004);
});
