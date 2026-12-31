// CoreGuard authorization decision emitter — Milestone 1 reference implementation.
//
// Emits a CoreGuard authorization decision (decision.json) as canonical JSON bytes, then
// writes manifest.json that lists every file in this package with its raw-byte SHA-256
// and byte length (manifest.json does not list itself). The manifest SHA-256 is the
// external pin the reviewer supplies out of band.
//
// Synthetic/local reference path. This is NOT a production authorization service.
// The default decision is emitted from the fixed synthetic request below by the pipeline;
// nobody types decision.json by hand.
//
// Usage: node examples/aer1-decision-binding/emit.mjs [--out-dir <dir>] [--created-at <rfc3339>]

import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const DEFAULT_DIR = path.dirname(fileURLToPath(import.meta.url));
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

// Fixed synthetic decision input. Swapping in another authorized action is a code
// change here, not a hand edit of decision.json.
export const DEFAULT_REQUEST = Object.freeze({
  id: "7d3f5a1e-2b4c-4d5e-8f6a-9b0c1d2e3f40",
  issuer: "CoreGuard",
  created_at: "2026-12-29T00:00:00Z",
  subject: "agent:poc-caller-01",
  policy: "allow one read only price lookup for BTC; no payment, no write, no other tool",
  scope: "single named tool call only",
  tool_call: Object.freeze({ name: "live_price", arguments: Object.freeze({ symbol: "BTC" }) }),
  verdict: "allow",
});

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// RFC 8785 (JCS) for the subset this record uses: strings, booleans, null, arrays,
// objects, and safe integers. Integer tokens outside +/-9007199254740991 are rejected.
export function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      throw new Error("only safe integers are allowed");
    }
    if (!Number.isSafeInteger(value)) {
      throw new Error("integer outside the safe range");
    }
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(value).sort(); // UTF-16 code unit order (RFC 8785)
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new Error(`${t} is not a JSON value`);
}

export function sha256(buf) {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

// Basic shape checks only: UUID id, UTC timestamp format, and tool_call name/arguments.
function validateDecision(record) {
  if (typeof record.id !== "string" || !UUID_RE.test(record.id)) throw new Error("id must be a lowercase UUID");
  if (typeof record.created_at !== "string" || !RFC3339_UTC_RE.test(record.created_at)) {
    throw new Error("created_at must be an RFC 3339 UTC timestamp (Z)");
  }
  const tc = record.tool_call;
  if (!isPlainObject(tc)) throw new Error("tool_call must be an object");
  if (typeof tc.name !== "string" || tc.name.length === 0) throw new Error("tool_call.name must be a non-empty string");
  if (!isPlainObject(tc.arguments)) throw new Error("tool_call.arguments must be an object");
  canonicalJson(record); // rejects non-JSON values and unsafe integers
}

// Builds the decision record from the default synthetic request with optional overrides.
// Field order here is irrelevant: canonicalJson sorts keys before writing bytes.
export function buildDecision(request = {}) {
  const r = { ...DEFAULT_REQUEST, ...request };
  const record = {
    schema: "coreguard.authorization-decision/1",
    kind: "authorization_decision",
    id: r.id,
    issuer: r.issuer,
    created_at: r.created_at,
    subject: r.subject,
    policy: r.policy,
    scope: r.scope,
    tool_call: r.tool_call,
    verdict: r.verdict,
  };
  validateDecision(record);
  return record;
}

export function decide(request = {}) {
  const decision = buildDecision(request);
  const bytes = Buffer.from(canonicalJson(decision), "utf8");
  return { decision, bytes, outputHash: sha256(bytes) };
}

function parseArgs(argv) {
  const out = { outDir: DEFAULT_DIR, createdAt: DEFAULT_REQUEST.created_at };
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
  const { bytes, outputHash } = decide({ created_at: createdAt });
  fs.writeFileSync(path.join(outDir, "decision.json"), bytes);

  // Manifest lists every regular file in the package except manifest.json itself.
  // dirent types come from readdir itself (no separate stat-then-read race).
  const files = {};
  const entries = fs
    .readdirSync(outDir, { withFileTypes: true })
    .filter((entry) => entry.name !== "manifest.json" && entry.isFile())
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const buf = fs.readFileSync(path.join(outDir, entry.name));
    files[entry.name] = { sha256: sha256(buf), bytes: buf.length };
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
