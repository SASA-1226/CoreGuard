// Vaultfire Model A — Evaluation Evidence Pipeline (synthetic/offline reference).
//
// Modes:
//   intake   decode (raw or strict base64), SHA-256 verify BEFORE parsing, validate
//            against the published schema, and store the exact original bytes.
//   evaluate verify pins, validate schemas, run JS + Python (+ Go when available),
//            require byte-identical reports, and freeze the evidence package.
//   verify   verify a frozen package against its out-of-band freeze pin, every file
//            digest/length, schemas, and (with --rerun) reproduce the report.
//
// This tool is offline and never reads baseline bundle.json, baseline
// receiver-expectations.json, or Vaultfire's expected-outcome table. It grants no
// payment, approval, escrow, settlement or delivery authority.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { strictParseBuffer } from "./evaluate.mjs";
import { validateSchema } from "./schema-validate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BASELINE = path.join(HERE, "..", "vaultfire-model-a");
const EXTERNAL_SCHEMA_PATH = path.join(HERE, "external-input-schema-v1.json");
const REPORT_SCHEMA_PATH = path.join(HERE, "report-schema-v1.json");
const EXTERNAL_SCHEMA = JSON.parse(fs.readFileSync(EXTERNAL_SCHEMA_PATH, "utf8"));
const REPORT_SCHEMA = JSON.parse(fs.readFileSync(REPORT_SCHEMA_PATH, "utf8"));
const PIN_RE = /^sha256:[0-9a-f]{64}$/;
const FROZEN_BASELINE_PIN = "sha256:30a9d2dd525dc593f01ade5a300d1f3572990ea8d1dd49b88c38201f8412ffff";
const EVAL_REVISION = "coreguard-vf-model-a-eval-v1";
const FREEZE_SCHEMA = "coreguard.vf-model-a.evidence-freeze/1";
const INTAKE_SCHEMA = "coreguard.vf-model-a.intake-record/1";
const FROZEN_FILES = {
  "inputs/case-mapping-v1.json": "case_mapping",
  "inputs/evidence-package.json": "evidence_package",
  "inputs/receiver-expectations.json": "receiver_expectations",
  "outputs/report.json": "report",
};
const ROLE_SCHEMA = {
  "receiver-expectations": EXTERNAL_SCHEMA.artifacts.receiver_expectations.json_schema,
  "evidence-package": EXTERNAL_SCHEMA.artifacts.evidence_package.json_schema,
  "case-mapping": EXTERNAL_SCHEMA.artifacts.case_mapping.json_schema,
  "expected-outcomes": EXTERNAL_SCHEMA.artifacts.expected_outcomes.json_schema,
};
const BOUNDARY = [
  "Offline synthetic/offline reference only; not a Vaultfire approval, audit, integration or production deployment.",
  "No payment, approval, escrow, settlement or delivery authority is granted.",
  "The freeze manifest proves byte-level consistency of the listed files against the supplied pin; it does not prove the inputs are truthful or independently held.",
];

class PipelineError extends Error {
  constructor(code, detail = "") {
    super(detail || code);
    this.code = code;
    this.detail = detail;
  }
}
function fail(code, detail = "") { throw new PipelineError(code, detail); }
function sha256Hex(buf) { return "sha256:" + createHash("sha256").update(buf).digest("hex"); }
function isObj(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function requirePin(value, code) {
  if (typeof value !== "string" || !PIN_RE.test(value)) fail(code);
  return value;
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--rerun") { out.rerun = true; continue; }
    if (!a.startsWith("--") || i + 1 >= argv.length) fail("ARGS_INVALID", `bad argument: ${a}`);
    out[a.slice(2)] = argv[++i];
  }
  return out;
}
function requireArg(args, name) {
  if (typeof args[name] !== "string" || args[name].length === 0) fail("ARGS_INVALID", `missing --${name}`);
  return args[name];
}
function rejectUnknown(args, allowed) {
  for (const k of Object.keys(args)) {
    if (k !== "_" && k !== "rerun" && !allowed.includes(k)) fail("ARGS_INVALID", `unknown flag --${k}`);
  }
}

// Strict transport decoder. The SHA-256 pin is always checked over the DECODED
// raw bytes before JSON parsing or schema validation. Canonical base64 is
// required after removing ASCII whitespace; whitespace inside the transfer
// encoding is tolerated, non-canonical padding or unrelated bytes are not.
function decodeTransport(filePath, encoding) {
  let raw;
  try { raw = fs.readFileSync(filePath); }
  catch { fail("INPUT_UNREADABLE", filePath); }
  if (encoding === "raw") return raw;
  if (encoding !== "base64") fail("ENCODING_INVALID", `unknown encoding: ${encoding}`);
  for (const b of raw) {
    if (!(b === 9 || b === 10 || b === 13 || b === 32 || (b >= 33 && b <= 126))) fail("BASE64_INVALID", "non-ASCII or control byte in base64 transport");
  }
  const cleaned = raw.toString("ascii").replace(/[\t\r\n ]+/g, "");
  if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) fail("BASE64_INVALID", "not strict standard base64");
  let bytes;
  try { bytes = Buffer.from(cleaned, "base64"); } catch { fail("BASE64_INVALID", "decode failed"); }
  if (bytes.length === 0 || bytes.toString("base64") !== cleaned) fail("BASE64_INVALID", "non-canonical base64");
  return bytes;
}

function parseStrict(bytes, code) {
  try { return strictParseBuffer(bytes); }
  catch (e) { fail(code, e.code || e.message || "strict JSON rejected"); }
}
function checkSchema(schema, value, code) {
  const errors = validateSchema(schema, value);
  if (errors.length > 0) fail(code, errors.slice(0, 3).join("; "));
}

function loadRevisionManifest(pin, manifestPath) {
  requirePin(pin, "REVISION_MANIFEST_PIN_REQUIRED");
  let raw;
  try { raw = fs.readFileSync(manifestPath); } catch { fail("REVISION_MANIFEST_UNREADABLE"); }
  const actual = sha256Hex(raw);
  if (actual !== pin) fail("REVISION_MANIFEST_PIN_MISMATCH");
  const manifest = parseStrict(raw, "REVISION_MANIFEST_INVALID");
  if (!isObj(manifest) || !isObj(manifest.files) || Object.keys(manifest.files).length === 0) fail("REVISION_MANIFEST_INVALID");
  const dir = path.dirname(manifestPath);
  for (const [name, expected] of Object.entries(manifest.files)) {
    if (typeof name !== "string" || !/^[A-Za-z0-9._/-]+$/.test(name) || name.includes("..") || path.isAbsolute(name) || typeof expected !== "string" || !PIN_RE.test(expected)) {
      fail("REVISION_MANIFEST_INVALID", name);
    }
    let bytes;
    try { bytes = fs.readFileSync(path.join(dir, name)); } catch { fail("REVISION_MANIFEST_INTEGRITY_FAILED", name); }
    if (sha256Hex(bytes) !== expected) fail("REVISION_MANIFEST_INTEGRITY_FAILED", name);
  }
  return { manifest, actual };
}

function evaluatorCommands(args, tmpDir) {
  const list = [
    { name: "javascript", cmd: process.execPath, pre: [path.join(HERE, "evaluate.mjs")] },
    { name: "python", cmd: args.python || process.env.PYTHON || "python3", pre: [path.join(HERE, "evaluate.py")] },
  ];
  const goCmd = args.go || process.env.GO || "go";
  const hasGo = spawnSync(goCmd, ["version"], { encoding: "utf8" }).status === 0;
  if (!hasGo) {
    if (process.env.REQUIRE_GO === "1") fail("GO_REQUIRED", "REQUIRE_GO=1 but Go was not found");
    return list;
  }
  const binary = path.join(tmpDir, "evaluate-go");
  const build = spawnSync(goCmd, ["build", "-o", binary, "evaluate.go"], { cwd: HERE, encoding: "utf8", timeout: 120000 });
  if (build.status !== 0) fail("GO_BUILD_FAILED", (build.stderr || build.stdout || "").slice(0, 300));
  list.push({ name: "go", cmd: binary, pre: [] });
  return list;
}

function evaluatorArgs({ baselineDir, baselinePin, receiverPath, receiverPin, evidencePath, evidencePin, mappingPath, mappingPin, revisionPin, revisionManifestPath, replayStorePath }) {
  const out = [
    "--baseline-dir", baselineDir,
    "--expected-baseline-manifest-sha256", baselinePin,
    "--receiver", receiverPath,
    "--receiver-sha256", receiverPin,
    "--evidence", evidencePath,
    "--evidence-sha256", evidencePin,
    "--case-mapping", mappingPath,
    "--case-mapping-sha256", mappingPin,
    "--expected-revision-manifest-sha256", revisionPin,
    "--revision-manifest", revisionManifestPath,
  ];
  if (replayStorePath) out.push("--replay-store", replayStorePath);
  return out;
}

function runEvaluatorParity(baseArgs, tmpDir, args) {
  const evals = evaluatorCommands(args, tmpDir);
  const results = [];
  for (const ev of evals) {
    const reportPath = path.join(tmpDir, `${ev.name}-report.json`);
    const r = spawnSync(ev.cmd, [...ev.pre, ...baseArgs, "--report", reportPath], { cwd: HERE, encoding: "utf8", timeout: 120000 });
    if (r.status !== 0) {
      fail("EVALUATOR_REJECTED", `${ev.name} exit ${r.status}: ${((r.stdout || "") + (r.stderr || "")).trim().slice(0, 500)}`);
    }
    if (!fs.existsSync(reportPath)) fail("REPORT_MISSING", ev.name);
    results.push({ name: ev.name, bytes: fs.readFileSync(reportPath) });
  }
  for (const r of results) {
    if (!r.bytes.equals(results[0].bytes)) fail("EVALUATOR_PARITY_MISMATCH", `${results[0].name} vs ${r.name}`);
  }
  return { bytes: results[0].bytes, languages: results.map((r) => r.name) };
}

function validateReport(report, codes = {}) {
  checkSchema(REPORT_SCHEMA, report, codes.schema || "REPORT_SCHEMA_INVALID");
  if (report.input_status !== "ACCEPTED") fail(codes.status || "REPORT_NOT_ACCEPTED");
  if (!Array.isArray(report.cases) || report.cases.length !== 34) fail(codes.cases || "REPORT_CASE_COUNT_INVALID");
  return report;
}

function countCases(report) {
  const c = { REVIEW_ONLY: 0, HOLD: 0, NOT_EVALUATED: 0, TOTAL: report.cases.length };
  for (const row of report.cases) {
    if (row.execution_status === "EXECUTED") c[row.decision] += 1;
    else c.NOT_EVALUATED += 1;
  }
  return c;
}

function walkFiles(root, prefix = "") {
  const out = [];
  for (const entry of fs.readdirSync(path.join(root, prefix), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...walkFiles(root, rel));
    else if (entry.isFile()) out.push(rel);
    else out.push(`non-file:${rel}`);
  }
  return out;
}

function modeIntake(args) {
  rejectUnknown(args, ["role", "input", "sha256", "out-dir", "encoding"]);
  const role = requireArg(args, "role");
  if (!ROLE_SCHEMA[role]) fail("ROLE_INVALID", role);
  const input = requireArg(args, "input");
  const pin = requirePin(requireArg(args, "sha256"), "SHA256_PIN_REQUIRED");
  const outDir = path.resolve(requireArg(args, "out-dir"));
  const encoding = args.encoding || "raw";
  if (!["raw", "base64"].includes(encoding)) fail("ENCODING_INVALID", encoding);
  const bytes = decodeTransport(input, encoding);
  const actual = sha256Hex(bytes);
  if (actual !== pin) fail("INTAKE_PIN_MISMATCH", `expected ${pin}, got ${actual}`);
  const value = parseStrict(bytes, "INPUT_JSON_INVALID");
  checkSchema(ROLE_SCHEMA[role], value, "SCHEMA_INVALID");

  fs.mkdirSync(outDir, { recursive: true });
  const target = path.join(outDir, `${role}.json`);
  if (fs.existsSync(target)) {
    const existing = fs.readFileSync(target);
    if (!existing.equals(bytes)) fail("INTAKE_CONFLICT", "existing frozen file differs");
  } else {
    fs.writeFileSync(target, bytes);
  }
  const record = {
    schema: INTAKE_SCHEMA,
    role,
    sha256: actual,
    bytes: bytes.length,
    schema_valid: true,
  };
  fs.writeFileSync(path.join(outDir, `${role}.intake.json`), JSON.stringify(record, null, 2) + "\n");
  console.log(`INTAKE OK role=${role} sha256=${actual} bytes=${bytes.length}`);
}

function modeEvaluate(args) {
  rejectUnknown(args, ["receiver", "receiver-sha256", "receiver-encoding", "evidence", "evidence-sha256", "evidence-encoding", "case-mapping", "case-mapping-sha256", "expected-baseline-manifest-sha256", "expected-revision-manifest-sha256", "baseline-dir", "revision-manifest", "replay-store", "out-dir", "python", "go"]);
  const receiverPathArg = requireArg(args, "receiver");
  const receiverPin = requirePin(requireArg(args, "receiver-sha256"), "RECEIVER_PIN_REQUIRED");
  const evidencePathArg = requireArg(args, "evidence");
  const evidencePin = requirePin(requireArg(args, "evidence-sha256"), "EVIDENCE_PIN_REQUIRED");
  const revisionPin = requirePin(requireArg(args, "expected-revision-manifest-sha256"), "REVISION_MANIFEST_PIN_REQUIRED");
  const outDir = path.resolve(requireArg(args, "out-dir"));
  const baselineDir = path.resolve(args["baseline-dir"] || BASELINE);
  const baselinePin = requirePin(args["expected-baseline-manifest-sha256"] || FROZEN_BASELINE_PIN, "BASELINE_PIN_REQUIRED");
  const revisionManifestPath = path.resolve(args["revision-manifest"] || path.join(HERE, "manifest.json"));
  if (fs.existsSync(outDir) && fs.readdirSync(outDir).length > 0) fail("OUT_DIR_NOT_EMPTY", outDir);

  // Revision manifest pin first: it pins the evaluator code/contracts we use.
  const rev = loadRevisionManifest(revisionPin, revisionManifestPath);

  // Transport decode + raw-byte SHA-256 BEFORE any parse or schema validation.
  const receiverBytes = decodeTransport(receiverPathArg, args["receiver-encoding"] || "raw");
  if (sha256Hex(receiverBytes) !== receiverPin) fail("RECEIVER_PIN_MISMATCH");
  const evidenceBytes = decodeTransport(evidencePathArg, args["evidence-encoding"] || "raw");
  if (sha256Hex(evidenceBytes) !== evidencePin) fail("EVIDENCE_PIN_MISMATCH");

  const mappingPath = path.resolve(args["case-mapping"] || path.join(HERE, "case-mapping-v1.json"));
  let mappingBytes;
  try { mappingBytes = fs.readFileSync(mappingPath); } catch { fail("MAPPING_UNREADABLE"); }
  const mappingPin = requirePin(args["case-mapping-sha256"] || (rev.manifest.files && rev.manifest.files["case-mapping-v1.json"]), "MAPPING_PIN_REQUIRED");
  if (sha256Hex(mappingBytes) !== mappingPin) fail("MAPPING_PIN_MISMATCH");

  // Strict parse + published-schema validation. Original bytes are never edited.
  const receiver = parseStrict(receiverBytes, "RECEIVER_INVALID");
  const evidence = parseStrict(evidenceBytes, "EVIDENCE_INVALID");
  const mapping = parseStrict(mappingBytes, "MAPPING_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.receiver_expectations.json_schema, receiver, "RECEIVER_SCHEMA_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.evidence_package.json_schema, evidence, "EVIDENCE_SCHEMA_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.case_mapping.json_schema, mapping, "MAPPING_SCHEMA_INVALID");

  // Freeze exact input bytes in fixed paths.
  fs.mkdirSync(path.join(outDir, "inputs"), { recursive: true });
  fs.mkdirSync(path.join(outDir, "outputs"), { recursive: true });
  const frozenReceiver = path.join(outDir, "inputs", "receiver-expectations.json");
  const frozenEvidence = path.join(outDir, "inputs", "evidence-package.json");
  const frozenMapping = path.join(outDir, "inputs", "case-mapping-v1.json");
  fs.writeFileSync(frozenReceiver, receiverBytes);
  fs.writeFileSync(frozenEvidence, evidenceBytes);
  fs.writeFileSync(frozenMapping, mappingBytes);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cg-vf-pipeline-"));
  try {
    const run = runEvaluatorParity(
      evaluatorArgs({
        baselineDir, baselinePin,
        receiverPath: frozenReceiver, receiverPin,
        evidencePath: frozenEvidence, evidencePin,
        mappingPath: frozenMapping, mappingPin,
        revisionPin, revisionManifestPath,
        replayStorePath: args["replay-store"] ? path.resolve(args["replay-store"]) : null,
      }),
      tmpDir,
      { python: args.python, go: args.go }
    );
    const report = validateReport(parseStrict(run.bytes, "REPORT_INVALID"));
    if (report.inputs.receiver_sha256 !== receiverPin || report.inputs.evidence_sha256 !== evidencePin ||
        report.inputs.case_mapping_sha256 !== mappingPin || report.inputs.baseline_manifest_sha256 !== baselinePin ||
        report.inputs.revision_manifest_sha256 !== rev.actual || report.revision_manifest_pin !== revisionPin) {
      fail("REPORT_PIN_MISMATCH");
    }
    const reportRel = "outputs/report.json";
    fs.writeFileSync(path.join(outDir, reportRel), run.bytes);

    const files = {};
    for (const rel of Object.keys(FROZEN_FILES).sort()) {
      const buf = fs.readFileSync(path.join(outDir, rel));
      files[rel] = { sha256: sha256Hex(buf), bytes: buf.length, role: FROZEN_FILES[rel] };
    }
    const counts = countCases(report);
    const requireGo = process.env.REQUIRE_GO === "1";
    const freeze = {
      schema: FREEZE_SCHEMA,
      evaluation_revision: EVAL_REVISION,
      baseline_manifest_pin: baselinePin,
      revision_manifest_pin: rev.actual,
      inputs: {
        baseline_manifest_pin: baselinePin,
        revision_manifest_pin: rev.actual,
        receiver_sha256: receiverPin,
        evidence_sha256: evidencePin,
        case_mapping_sha256: mappingPin,
      },
      report: {
        path: reportRel,
        sha256: files[reportRel].sha256,
        bytes: files[reportRel].bytes,
        input_status: report.input_status,
        cases_total: counts.TOTAL,
        review_only: counts.REVIEW_ONLY,
        hold: counts.HOLD,
        not_evaluated: counts.NOT_EVALUATED,
      },
      parity: {
        required: requireGo ? ["javascript", "python", "go"] : ["javascript", "python"],
        optional: requireGo ? [] : ["go"],
        executed: run.languages,
      },
      files,
      boundary: BOUNDARY,
    };
    const freezeBytes = Buffer.from(JSON.stringify(freeze, null, 2) + "\n", "utf8");
    fs.writeFileSync(path.join(outDir, "freeze-manifest.json"), freezeBytes);
    const freezePin = sha256Hex(freezeBytes);
    fs.writeFileSync(path.join(outDir, "freeze-manifest.sha256"), `${freezePin}  freeze-manifest.json\n`);
    console.log(`EVALUATION PIPELINE: OK (${counts.TOTAL} cases: ${counts.REVIEW_ONLY} REVIEW_ONLY, ${counts.HOLD} HOLD, ${counts.NOT_EVALUATED} NOT_EVALUATED; parity ${run.languages.join("+")})`);
    console.log(`FREEZE: ${freezePin}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function modeVerify(args) {
  rejectUnknown(args, ["freeze-dir", "expected-freeze-sha256", "baseline-dir", "revision-manifest", "python", "go"]);
  const dir = path.resolve(requireArg(args, "freeze-dir"));
  const pin = requirePin(requireArg(args, "expected-freeze-sha256"), "FREEZE_PIN_REQUIRED");
  const manifestPath = path.join(dir, "freeze-manifest.json");
  let raw;
  try { raw = fs.readFileSync(manifestPath); } catch { fail("FREEZE_MANIFEST_UNREADABLE"); }
  const actualPin = sha256Hex(raw);
  if (actualPin !== pin) fail("FREEZE_PIN_MISMATCH");
  const freeze = parseStrict(raw, "FREEZE_MANIFEST_INVALID");
  if (!isObj(freeze) || freeze.schema !== FREEZE_SCHEMA || freeze.evaluation_revision !== EVAL_REVISION) fail("FREEZE_MANIFEST_INVALID");
  const baselinePin = requirePin(freeze.baseline_manifest_pin, "FREEZE_MANIFEST_INVALID");
  const revisionPin = requirePin(freeze.revision_manifest_pin, "FREEZE_MANIFEST_INVALID");
  if (!isObj(freeze.files)) fail("FREEZE_MANIFEST_INVALID");
  const expectedKeys = Object.keys(FROZEN_FILES).sort();
  const actualKeys = Object.keys(freeze.files).sort();
  if (JSON.stringify(actualKeys) !== JSON.stringify(expectedKeys)) fail("FREEZE_FILE_SET_MISMATCH");
  const allowed = new Set([...expectedKeys, "freeze-manifest.json", "freeze-manifest.sha256"]);
  const onDisk = walkFiles(dir).sort();
  if (onDisk.some((f) => !allowed.has(f)) || expectedKeys.some((f) => !onDisk.includes(f))) fail("FREEZE_FILE_SET_MISMATCH", onDisk.join(","));
  const sidecar = path.join(dir, "freeze-manifest.sha256");
  if (fs.existsSync(sidecar)) {
    const first = fs.readFileSync(sidecar, "utf8").trim().split(/\s+/)[0];
    if (first !== actualPin) fail("FREEZE_SIDECAR_MISMATCH");
  }
  for (const rel of expectedKeys) {
    const entry = freeze.files[rel];
    if (!isObj(entry) || entry.role !== FROZEN_FILES[rel] || typeof entry.sha256 !== "string" || !PIN_RE.test(entry.sha256) || !Number.isInteger(entry.bytes) || entry.bytes < 0) fail("FREEZE_MANIFEST_INVALID", rel);
    let buf;
    try { buf = fs.readFileSync(path.join(dir, rel)); } catch { fail("FREEZE_FILE_MISSING", rel); }
    if (buf.length !== entry.bytes || sha256Hex(buf) !== entry.sha256) fail("FREEZE_FILE_DIGEST_MISMATCH", rel);
  }
  if (freeze.inputs.receiver_sha256 !== freeze.files["inputs/receiver-expectations.json"].sha256 ||
      freeze.inputs.evidence_sha256 !== freeze.files["inputs/evidence-package.json"].sha256 ||
      freeze.inputs.case_mapping_sha256 !== freeze.files["inputs/case-mapping-v1.json"].sha256 ||
      freeze.inputs.baseline_manifest_pin !== baselinePin || freeze.inputs.revision_manifest_pin !== revisionPin ||
      freeze.report.sha256 !== freeze.files["outputs/report.json"].sha256 ||
      freeze.report.bytes !== freeze.files["outputs/report.json"].bytes) {
    fail("FREEZE_PIN_BINDING_MISMATCH");
  }
  const receiver = parseStrict(fs.readFileSync(path.join(dir, "inputs/receiver-expectations.json")), "RECEIVER_INVALID");
  const evidence = parseStrict(fs.readFileSync(path.join(dir, "inputs/evidence-package.json")), "EVIDENCE_INVALID");
  const mapping = parseStrict(fs.readFileSync(path.join(dir, "inputs/case-mapping-v1.json")), "MAPPING_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.receiver_expectations.json_schema, receiver, "RECEIVER_SCHEMA_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.evidence_package.json_schema, evidence, "EVIDENCE_SCHEMA_INVALID");
  checkSchema(EXTERNAL_SCHEMA.artifacts.case_mapping.json_schema, mapping, "MAPPING_SCHEMA_INVALID");
  const reportBytes = fs.readFileSync(path.join(dir, "outputs/report.json"));
  const report = validateReport(parseStrict(reportBytes, "REPORT_INVALID"));
  const counts = countCases(report);
  if (freeze.report.input_status !== report.input_status || freeze.report.cases_total !== counts.TOTAL ||
      freeze.report.review_only !== counts.REVIEW_ONLY || freeze.report.hold !== counts.HOLD ||
      freeze.report.not_evaluated !== counts.NOT_EVALUATED || freeze.report.sha256 !== sha256Hex(reportBytes)) {
    fail("FREEZE_REPORT_BINDING_MISMATCH");
  }
  if (report.inputs.receiver_sha256 !== freeze.inputs.receiver_sha256 ||
      report.inputs.evidence_sha256 !== freeze.inputs.evidence_sha256 ||
      report.inputs.case_mapping_sha256 !== freeze.inputs.case_mapping_sha256 ||
      report.inputs.baseline_manifest_sha256 !== baselinePin ||
      report.inputs.revision_manifest_sha256 !== revisionPin || report.revision_manifest_pin !== revisionPin) {
    fail("FREEZE_REPORT_PIN_MISMATCH");
  }
  if (args.rerun) {
    const baselineDir = path.resolve(args["baseline-dir"] || BASELINE);
    const revisionManifestPath = path.resolve(args["revision-manifest"] || path.join(HERE, "manifest.json"));
    loadRevisionManifest(revisionPin, revisionManifestPath);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cg-vf-pipeline-verify-"));
    try {
      const out = runEvaluatorParity(
        evaluatorArgs({
          baselineDir, baselinePin,
          receiverPath: path.join(dir, "inputs/receiver-expectations.json"), receiverPin: freeze.inputs.receiver_sha256,
          evidencePath: path.join(dir, "inputs/evidence-package.json"), evidencePin: freeze.inputs.evidence_sha256,
          mappingPath: path.join(dir, "inputs/case-mapping-v1.json"), mappingPin: freeze.inputs.case_mapping_sha256,
          revisionPin, revisionManifestPath,
          replayStorePath: null,
        }),
        tmpDir,
        { python: args.python, go: args.go }
      );
      if (!out.bytes.equals(reportBytes)) fail("REPRODUCTION_MISMATCH");
      console.log(`REPRODUCED: report bytes identical (parity ${out.languages.join("+")})`);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
  console.log(`FREEZE VERIFIED (${expectedKeys.length} files; sha256=${actualPin})`);
}

const mode = process.argv[2];
try {
  const args = parseArgs(process.argv.slice(3));
  if (mode === "intake") modeIntake(args);
  else if (mode === "evaluate") modeEvaluate(args);
  else if (mode === "verify") modeVerify(args);
  else fail("USAGE_INVALID", "usage: pipeline.mjs <intake|evaluate|verify> ...");
} catch (e) {
  if (e instanceof PipelineError) {
    console.error(`PIPELINE: FAIL (${e.code})${e.detail ? ` — ${e.detail}` : ""}`);
    process.exitCode = 2;
  } else {
    console.error(`PIPELINE: FAIL (INTERNAL_ERROR) — ${e && e.message ? e.message : e}`);
    process.exitCode = 2;
  }
}
