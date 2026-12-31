// End-to-end proof for the CoreGuard decision record over a real execution receipt:
//   1. run the emitter and check its bytes equal the committed decision.json;
//   2. build a pair pack (decision.json + manifest.json + provided receipt + pair record)
//      in a temp directory, pinned with the manifest SHA-256;
//   3. run verify_pair.py with the pin and show its output and exit code.
//
// The execution receipt is supplied by the caller (--zambo-execution <path>), read in
// place and never written into the repository. The pair record generated in the temp
// directory is synthetic and labelled DEMO_PAIR_OVER_PROVIDED_RECEIPT.
//
// Usage: node examples/aer1-decision-binding/prove.mjs --zambo-execution <path> [--pack-out <dir>] [--python <bin>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { canonicalJson, decide, sha256 } from "./emit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PAIR_TOOL = "bind_authorization_decision_to_execution_receipt";
const DEMO_PROVENANCE_CLASS = "DEMO_PAIR_OVER_PROVIDED_RECEIPT";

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
  if (!out.zamboExecution) {
    console.error("PROVE: FAIL — --zambo-execution <path> is required (real receipt only)");
    process.exit(2);
  }
  return out;
}

// Pair record citing {id, output_hash} for the decision and the provided receipt.
function pairRecord({ decision, decisionHash, receipt, resultText }) {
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
  const payload = { inputs, outputs, tool: PAIR_TOOL };
  const payloadBytes = Buffer.from(canonicalJson(payload), "utf8");
  const meta = {
    created_at: "2026-12-29T00:00:01Z",
    id: "5a17e71c-0000-4000-8000-000000000002",
    provenance_class: DEMO_PROVENANCE_CLASS,
    tool: PAIR_TOOL,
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

const receiptPath = path.resolve(args.zamboExecution);
const zexec = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
const pair = pairRecord({
  decision,
  decisionHash: outputHash,
  receipt: zexec.receipt,
  resultText: zexec.result_text,
});
fs.writeFileSync(path.join(packDir, "zambo_execution.json"), JSON.stringify(zexec, null, 2) + "\n");
fs.writeFileSync(path.join(packDir, "pair.json"), JSON.stringify(pair, null, 2) + "\n");

console.log(`emitter decision.json: ${bytes.length} bytes, output_hash ${outputHash}`);
console.log(`manifest pin (external, SHA-256 of manifest.json): ${pin}`);
console.log(`receipt source: ${receiptPath}`);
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
