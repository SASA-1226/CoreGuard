// CoreGuard authorization decision emitter — Milestone 1 reference implementation.
//
// Emits a CoreGuard authorization decision (decision.json) as canonical JSON bytes, then
// writes manifest.json that lists every file in this package with its raw-byte SHA-256
// and byte length (manifest.json does not list itself). The manifest SHA-256 is the
// external pin the reviewer supplies out of band.
//
// Synthetic/local reference path. This is NOT a production authorization service.
// The decision is emitted from the fixed synthetic request below by the pipeline; nobody
// types decision.json by hand.
//
// Usage: node examples/aer1-decision-binding/emit.mjs [--out-dir <dir>] [--created-at <rfc3339>]

import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const DEFAULT_DIR = path.dirname(fileURLToPath(import.meta.url));
const SYNTHETIC_CREATED_AT = "2026-12-29T00:00:00Z";

// RFC 8785 (JCS) for the subset this record uses: strings, booleans, null, arrays,
// objects, and safe integers. Integer tokens outside +/-9007199254740991 are rejected.
function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value)) throw new Error("unsupported number in canonical JSON");
    if (!Number.isSafeInteger(value)) throw new Error("unsafe integer in canonical JSON");
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(value).sort(); // UTF-16 code unit order (RFC 8785)
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new Error(`unsupported type in canonical JSON: ${t}`);
}

function sha256(buf) {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

// Fixed synthetic decision input. Swapping in another authorized read-only action is a
// code change here, not a hand edit of decision.json.
export function buildDecision({ createdAt = SYNTHETIC_CREATED_AT } = {}) {
  return {
    schema: "coreguard.authorization-decision/1",
    kind: "authorization_decision",
    id: "7d3f5a1e-2b4c-4d5e-8f6a-9b0c1d2e3f40",
    issuer: "CoreGuard",
    created_at: createdAt,
    subject: "agent:poc-caller-01",
    policy: "allow one read only price lookup for BTC; no payment, no write, no other tool",
    scope: "single named tool call only",
    tool_call: { name: "live_price", arguments: { symbol: "BTC" } },
    verdict: "allow",
  };
}

export function decide({ createdAt } = {}) {
  const decision = buildDecision({ createdAt });
  const bytes = Buffer.from(canonicalJson(decision), "utf8");
  return { decision, bytes, outputHash: sha256(bytes) };
}

function parseArgs(argv) {
  const out = { outDir: DEFAULT_DIR, createdAt: SYNTHETIC_CREATED_AT };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out-dir") out.outDir = argv[++i];
    else if (argv[i] === "--created-at") out.createdAt = argv[++i];
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  return out;
}

function emit(argv) {
  const { outDir, createdAt } = parseArgs(argv);
  fs.mkdirSync(outDir, { recursive: true });
  const { bytes, outputHash } = decide({ createdAt });
  fs.writeFileSync(path.join(outDir, "decision.json"), bytes);

  // Manifest lists every regular file in the package except manifest.json itself.
  const files = {};
  const names = fs.readdirSync(outDir).filter((n) => n !== "manifest.json").sort();
  for (const name of names) {
    const p = path.join(outDir, name);
    if (!fs.statSync(p).isFile()) continue;
    const buf = fs.readFileSync(p);
    files[name] = { sha256: sha256(buf), bytes: buf.length };
  }
  const manifest = {
    suiteId: "CG-AER1-DECISION-BINDING",
    schema: "coreguard.aer1-decision-binding.manifest/1",
    canonicalization: {
      profile: "RFC 8785 (JCS) with unsafe-integer guard (subset used: strings, booleans, null, arrays, objects, safe integers)",
      decisionHash: "SHA-256 over the raw bytes of decision.json (which are its canonical bytes)",
      fileHash: "SHA-256 over raw bytes",
    },
    trustAnchor:
      "External manifest SHA-256 pin supplied out-of-package (e.g. the commit reference or the reviewer message). A pin computed from this same directory is self-referential and is NOT independent verification.",
    files,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8");
  fs.writeFileSync(path.join(outDir, "manifest.json"), manifestBytes);
  const pin = sha256(manifestBytes);

  console.log(`Wrote decision.json (${bytes.length} bytes)`);
  console.log(`decision output_hash: ${outputHash}`);
  console.log(`Wrote manifest.json (${Object.keys(files).length} files)`);
  console.log(`manifest pin: ${pin}`);
  return { decisionBytes: bytes, outputHash, pin };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  emit(process.argv.slice(2));
}
