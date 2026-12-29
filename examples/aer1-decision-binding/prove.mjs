// End-to-end proof for the CoreGuard decision record:
//   1. run the emitter and check its bytes equal the committed decision.json;
//   2. build a pair pack (decision.json + manifest.json + execution receipt + pair record)
//      in a temp directory, pinned with the manifest SHA-256;
//   3. run verify_pair.py with the pin and show its output and exit code.
//
// By default the execution receipt is a clearly labelled synthetic fixture generated
// here (fresh Ed25519 key, not a real execution). Pass --zambo-execution <path> to pair
// the emitted decision with a real receipt file instead; the receipt file is read in
// place and never written into the repository.
//
// Usage: node examples/aer1-decision-binding/prove.mjs [--zambo-execution <path>] [--pack-out <dir>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { fileURLToPath } from "node:url";
import { canonicalJson, decide, sha256 } from "./emit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RESULT_TEXT = "BTC-USD spot price 91234.50 (synthetic fixture)";

function parseArgs(argv) {
  const out = { zamboExecution: null, packOut: null, python: process.env.PYTHON || "python3" };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--zambo-execution") out.zamboExecution = argv[++i];
    else if (argv[i] === "--pack-out") out.packOut = argv[++i];
    else if (argv[i] === "--python") out.python = argv[++i];
    else {
      console.error(`unknown argument: ${argv[i]}`);
      process.exit(2);
    }
  }
  return out;
}

function syntheticReceipt(decision, resultText) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const tool = { name: decision.tool_call.name, scope: "trial_or_pass", version: "0.0.0-synthetic" };
  const execPayload = {
    caller: { id: "sha256:" + "1".repeat(64), type: "session" },
    issuer_claims: { provenance_class: "SYNTHETIC_TEST_FIXTURE" },
    output: { text: resultText },
    receipt_schema_version: "0.4",
    side_effects: { external: false, financial: false },
    tool,
  };
  const canonicalBytes = Buffer.from(canonicalJson(execPayload), "utf8");
  const outputHash = sha256(canonicalBytes);
  const receipt = {
    id: "a2537218-781c-4422-900e-daf772c7a21a",
    canonical_bytes: canonicalBytes.toString("base64"),
    canonical_byte_length: canonicalBytes.length,
    output_hash: outputHash,
    receipt_schema_version: "0.4",
    tool: tool.name,
    tool_context: { name: tool.name, scope: tool.scope, version: tool.version },
    provenance: { request: decision.tool_call.arguments, source: "synthetic.test.fixture" },
  };
  const thumb = createHash("sha256").update(canonicalJson({ crv: "Ed25519", kty: "OKP", x: jwk.x })).digest("base64url");
  const commitment =
    `{"profile":"aer1-attribution/1","receipt_id":${JSON.stringify(receipt.id)},` +
    `"output_hash":${JSON.stringify(outputHash)},"caller_scope":"trial_or_pass",` +
    `"key_thumbprint":${JSON.stringify(thumb)}}`;
  const digest = createHash("sha256").update(Buffer.from(commitment, "utf8")).digest();
  receipt.attribution = {
    profile: "aer1-attribution/1",
    alg: "Ed25519",
    key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
    key_thumbprint: thumb,
    signature: sign(null, digest, privateKey).toString("base64url"),
  };
  return {
    note: "SYNTHETIC TEST FIXTURE — not a real execution",
    receipt,
    result_text: resultText,
    session_goal_named_decision_id: decision.id,
  };
}

function pairRecord({ decision, decisionHash, receipt, resultText, provenanceClass }) {
  const inputs = {
    decision: { id: decision.id, output_hash: decisionHash },
    execution_receipt: { id: receipt.id, output_hash: receipt.output_hash },
    tool_call: decision.tool_call,
  };
  const outputs = {
    decision: { id: decision.id, output_hash: decisionHash },
    execution_receipt: { id: receipt.id, output_hash: receipt.output_hash },
    result_text: resultText,
    verdict: "pair_bound",
  };
  const payload = { inputs, outputs, tool: "bind_authorization_decision_to_execution_receipt" };
  const payloadBytes = Buffer.from(canonicalJson(payload), "utf8");
  const meta = {
    created_at: "2026-12-29T00:00:01Z",
    id: "3c0c1b6a-5e2d-4f0a-9d10-aa11bb22cc33",
    provenance_class: provenanceClass,
    tool: "bind_authorization_decision_to_execution_receipt",
  };
  return {
    id: meta.id,
    receipt_schema_version: "0.4",
    receipt_type: "execution",
    created_at: meta.created_at,
    provenance_class: meta.provenance_class,
    tool: meta.tool,
    hash_algorithm: "sha256",
    canonical_bytes: payloadBytes.toString("base64"),
    canonical_byte_length: payloadBytes.length,
    output_hash: sha256(payloadBytes),
    metadata_hash: sha256(Buffer.from(canonicalJson(meta), "utf8")),
  };
}

const args = parseArgs(process.argv.slice(2));
const { decision, bytes, outputHash } = decide();
const committed = fs.readFileSync(path.join(HERE, "decision.json"));
if (!bytes.equals(committed)) {
  console.error("PROVE: FAIL — emitter output differs from the committed decision.json");
  process.exit(1);
}
const manifestBytes = fs.readFileSync(path.join(HERE, "manifest.json"));
const pin = sha256(manifestBytes);
const manifest = JSON.parse(manifestBytes.toString("utf8"));
const entry = manifest.files["decision.json"];
if (!entry || entry.sha256 !== outputHash || entry.bytes !== bytes.length) {
  console.error("PROVE: FAIL — committed manifest.json does not pin the emitted decision.json (re-run emit.mjs)");
  process.exit(1);
}

const packDir = args.packOut ? path.resolve(args.packOut) : fs.mkdtempSync(path.join(os.tmpdir(), "cg-aer1-prove-"));
fs.mkdirSync(packDir, { recursive: true });
fs.writeFileSync(path.join(packDir, "decision.json"), bytes);
fs.writeFileSync(path.join(packDir, "manifest.json"), manifestBytes);

let zexec;
let provenanceClass;
if (args.zamboExecution) {
  zexec = JSON.parse(fs.readFileSync(path.resolve(args.zamboExecution), "utf8"));
  provenanceClass = "DEMO_PAIR_OVER_PROVIDED_RECEIPT";
} else {
  zexec = syntheticReceipt(decision, RESULT_TEXT);
  provenanceClass = "SYNTHETIC_TEST_FIXTURE";
}
const pair = pairRecord({ decision, decisionHash: outputHash, receipt: zexec.receipt, resultText: zexec.result_text, provenanceClass });
fs.writeFileSync(path.join(packDir, "zambo_execution.json"), JSON.stringify(zexec, null, 2) + "\n");
fs.writeFileSync(path.join(packDir, "pair.json"), JSON.stringify(pair, null, 2) + "\n");

console.log(`emitter decision.json: ${bytes.length} bytes, output_hash ${outputHash}`);
console.log(`manifest pin (external, SHA-256 of manifest.json): ${pin}`);
console.log(`receipt source: ${args.zamboExecution ? path.resolve(args.zamboExecution) : "synthetic fixture generated by prove.mjs"}`);
console.log(`pack dir: ${packDir}`);
console.log("");

const run = spawnSync(args.python, [path.join(HERE, "verify_pair.py"), packDir, "--expected-manifest-sha256", pin], {
  encoding: "utf8",
});
process.stdout.write(run.stdout || "");
process.stderr.write(run.stderr || "");
if (run.status === 0) {
  console.log("");
  console.log("PROVE: OK — emitter output is pinned and verify_pair.py exited 0");
} else {
  console.error(`PROVE: FAIL — verify_pair.py exited ${run.status}`);
}
process.exit(run.status ?? 1);
