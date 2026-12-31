import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateSchema } from "../../examples/vaultfire-model-a-eval-v1/schema-validate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const EVAL_DIR = path.join(ROOT, "examples", "vaultfire-model-a-eval-v1");
const PIPELINE = path.join(EVAL_DIR, "pipeline.mjs");
const FIXTURE_DIR = path.join(ROOT, "examples", "vaultfire-model-a-receiver-fixture");
const FIXTURE = path.join(FIXTURE_DIR, "receiver-expectations.json");
const INTAKE_RECORD = path.join(FIXTURE_DIR, "receiver-expectations.intake.json");
const RECEIVER_PIN = "sha256:a89353aba4adf0ac1f540e0b0dcf4e542a7f3717152e5c1112498eece95845e6";
const sha = (buf) => "sha256:" + createHash("sha256").update(buf).digest("hex");
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));

test("Vaultfire receiver fixture: exact bytes, base64 intake, schema validation, mapping and wrong-pin rejection", () => {
  const bytes = fs.readFileSync(FIXTURE);
  assert.equal(bytes.length, 1996);
  assert.equal(sha(bytes), RECEIVER_PIN);
  assert.equal(bytes[0], 0x7b, "fixture must start with JSON '{' and have no BOM");
  assert.equal(bytes.includes(0x0d), false, "fixture must use LF line endings");

  const receiver = JSON.parse(bytes.toString("utf8"));
  assert.equal(receiver.schema, "coreguard.vf-model-a.receiver-expectations/4");
  assert.equal(receiver.expected.request_id, "VF-CG-RX-4817");
  assert.equal(receiver.requireIssuerSignature, true);

  const externalSchema = readJson(path.join(EVAL_DIR, "external-input-schema-v1.json"));
  assert.deepEqual(
    validateSchema(externalSchema.artifacts.receiver_expectations.json_schema, receiver),
    [],
    "fixture must satisfy the published receiver schema"
  );

  const mapping = readJson(path.join(EVAL_DIR, "case-mapping-v1.json"));
  assert.equal(mapping.cases.length, 34);
  assert.equal(new Set(mapping.cases.map((c) => c.case_id)).size, 34);

  const committedIntake = readJson(INTAKE_RECORD);
  assert.deepEqual(committedIntake, {
    schema: "coreguard.vf-model-a.intake-record/1",
    role: "receiver-expectations",
    sha256: RECEIVER_PIN,
    bytes: 1996,
    schema_valid: true,
  });

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-vf-receiver-"));
  try {
    const b64Path = path.join(root, "receiver.b64");
    fs.writeFileSync(b64Path, bytes.toString("base64").replace(/.{1,64}/g, "$&\n"));
    const outDir = path.join(root, "intake");
    const ok = spawnSync(process.execPath, [
      PIPELINE, "intake",
      "--role", "receiver-expectations",
      "--input", b64Path,
      "--encoding", "base64",
      "--sha256", RECEIVER_PIN,
      "--out-dir", outDir,
    ], { cwd: ROOT, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /INTAKE OK role=receiver-expectations sha256=sha256:a89353aba4adf0ac1f540e0b0dcf4e542a7f3717152e5c1112498eece95845e6 bytes=1996/);
    assert.ok(fs.readFileSync(path.join(outDir, "receiver-expectations.json")).equals(bytes));
    assert.deepEqual(readJson(path.join(outDir, "receiver-expectations.intake.json")), committedIntake);

    const badDir = path.join(root, "wrong-pin");
    const bad = spawnSync(process.execPath, [
      PIPELINE, "intake",
      "--role", "receiver-expectations",
      "--input", b64Path,
      "--encoding", "base64",
      "--sha256", "sha256:" + "0".repeat(64),
      "--out-dir", badDir,
    ], { cwd: ROOT, encoding: "utf8" });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /INTAKE_PIN_MISMATCH/);
    assert.equal(fs.existsSync(path.join(badDir, "receiver-expectations.json")), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
