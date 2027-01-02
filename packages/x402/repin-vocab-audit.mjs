#!/usr/bin/env node
/**
 * repin-vocab-audit.mjs — CG-X402-REPIN/2, the controlled vocabulary re-pin
 * audit for verify402 at c47dd8f (x402 issue #4293).
 *
 * A re-pin that moves a paid status vocabulary is not the same shape as the
 * earlier docs/website/free-example move. Here both hosts move, and six files
 * the earlier profile required byte-identical are edited on purpose. This
 * profile does not loosen the protected-surface rule. It pins the only allowed
 * edits line by line, keeps the other thirteen protected files byte-identical,
 * prints the categories beside both pins separately, and records the one
 * contradiction the rename fixes:
 *
 *   before: cancelled under 60 s -> can_still_be_paid with safeToPayAgain false
 *   after:  cancelled under 60 s -> cancelled_not_final with safeToPayAgain false,
 *                                  transaction named, advice says ask again in a minute
 *
 * It also records that evm-payment.mjs still returns pending to recovery, that
 * prices, status codes, the 10-minute window and the 3-replay limit stay put,
 * and that the CoreGuard frozen auth-state packet x402-auth-state-v0.2 is not
 * rewritten (it already forbids can_still_be_paid for a 59-second-old
 * cancellation).
 *
 * Offline, deterministic, caller-supplied evidence only: no network, no wallet,
 * no payment, no chain read, no re-run of the paid service.
 * VERIFIED != SAFE; PASS != SAFE.
 *
 * Usage:
 *   node packages/x402/repin-vocab-audit.mjs --evidence <evidence.json>
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SPEC = "CG-X402-REPIN/2";
export const PROFILE = "x402-repin-vocab-audit";
export const AUDIT_SCHEMA = "CG-X402-REPIN-VOCAB-AUDIT/1";
export const BOUNDARY =
  "Offline audit of caller-supplied commit, diff and vocabulary evidence only: no network, no wallet, no signer, no payment, no settlement, no chain read and no re-run of the paid service. Pins and rule-surface claims are verified against pinned blob pairs and exact added/removed line allowlists; a controlled vocabulary edit is not a safety claim, a settlement result or proof of live behaviour. VERIFIED != SAFE; PASS != SAFE.";

export const FROZEN_AUTH_STATE = Object.freeze({
  packetId: "x402-auth-state-v0.2",
  packetSha256: "6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17",
  packetBytes: 77496,
});

export const PINNED = Object.freeze({
  productionBefore: "df10aecc65c825660c44af7096bf4eb298ac0ac7",
  testBefore: "3f64f4805647fab046e9efd90601b51564438e09",
  head: "c47dd8f5bf4e6d6d73de42b6e9f77675cb0f38ce",
  productionDiffBytes: 28154,
  productionDiffSha256: "09848f82afe10b2ce76407586d4a57d978c4f47ce17bcfc2a6a053cfdc5367dd",
  testDiffBytes: 93517,
  testDiffSha256: "2c1a0d788a30d3a4c62c3c8b4ae06f770f8fb1e0ad89910bb1f0c1b8ff87ad8f",
});

export const PROTECTED_SURFACES = Object.freeze([
  "src/recovery.mjs",
  "src/recovery-store.mjs",
  "src/recovery-persistence.mjs",
  "src/settlement-recovery.mjs",
  "src/payment-mode.mjs",
  "src/payment-status.mjs",
  "src/evm-payment.mjs",
  "src/config.mjs",
  "src/openapi.mjs",
  "src/paid-engine.mjs",
  "src/facilitator-client.mjs",
  "src/preflight.mjs",
  "src/inspect.mjs",
  "mcp-bridge/paid-call.mjs",
  "mcp-bridge/payment-policy.mjs",
  "mcp-bridge/pending-store.mjs",
  "mcp-bridge/x402-client.mjs",
  "mcp-bridge/index.mjs",
]);

// Every protected file is pinned to its exact blob pair. Thirteen are unchanged
// at c47dd8f; the five controlled edits are listed in CONTROLLED_BLOBS below.
export const PROTECTED_BLOBS = Object.freeze({
  "src/recovery.mjs": Object.freeze({
    before: "314c160e86c98c7c93221dcd03ef939bfb25d185",
    after: "314c160e86c98c7c93221dcd03ef939bfb25d185",
  }),
  "src/recovery-store.mjs": Object.freeze({
    before: "4694359ff68db43baca60d717eca7f0271040d53",
    after: "4694359ff68db43baca60d717eca7f0271040d53",
  }),
  "src/recovery-persistence.mjs": Object.freeze({
    before: "0cc48078a9330ea6295e2d3fa3bc3352c7796312",
    after: "0cc48078a9330ea6295e2d3fa3bc3352c7796312",
  }),
  "src/settlement-recovery.mjs": Object.freeze({
    before: "9cc7430525b75ed04334c6a2b7b863db2e8cb9b3",
    after: "9cc7430525b75ed04334c6a2b7b863db2e8cb9b3",
  }),
  "src/payment-mode.mjs": Object.freeze({
    before: "e030185713d5ee60fc78ec524cc0c43323df886b",
    after: "8813e1222fa6fe6c54c89565fde9c359f767cd9d",
  }),
  "src/payment-status.mjs": Object.freeze({
    before: "900ab62010d018a7e2a4dfad2d75c677e1f0ee1c",
    after: "379d687b24f67bebad034d9f6988f27d54d675b2",
  }),
  "src/evm-payment.mjs": Object.freeze({
    before: "e1278562458067260a2ad84c85fef85477a70b40",
    after: "dee0ef9359cfa528b97ae16f2dd37840c7ad1c9e",
  }),
  "src/config.mjs": Object.freeze({
    before: "67113778c77778dd3174cee6c7a3ca1de51f7fd2",
    after: "67113778c77778dd3174cee6c7a3ca1de51f7fd2",
  }),
  "src/openapi.mjs": Object.freeze({
    before: "7a09b930a93a5c186bb3e07d0f43d8903a538d92",
    after: "17e3a980526effb92cc6bbdb05f026752d9df503",
  }),
  "src/paid-engine.mjs": Object.freeze({
    before: "6c31e1c4e6db8d21f433be094e0874c898554001",
    after: "6c31e1c4e6db8d21f433be094e0874c898554001",
  }),
  "src/facilitator-client.mjs": Object.freeze({
    before: "2cc302c3f5b88de0291ab36e6a47e52d5df1fa70",
    after: "2cc302c3f5b88de0291ab36e6a47e52d5df1fa70",
  }),
  "src/preflight.mjs": Object.freeze({
    before: "9f5cb43d9623e2c6cdce0bd5400a1eff50636886",
    after: "96d2d82bbf3b8fd924f3f2c44bb6e235f7f7dd22",
  }),
  "src/inspect.mjs": Object.freeze({
    before: "da96deeb1fd8c559f4ae785ae15ed24744e6ea96",
    after: "da96deeb1fd8c559f4ae785ae15ed24744e6ea96",
  }),
  "mcp-bridge/paid-call.mjs": Object.freeze({
    before: "3f345e9c1dc8c5fbc2ea39c54e2bae23cbecbae1",
    after: "3f345e9c1dc8c5fbc2ea39c54e2bae23cbecbae1",
  }),
  "mcp-bridge/payment-policy.mjs": Object.freeze({
    before: "dc13f10502f0fa8ebecd4938187b78f73e24e726",
    after: "dc13f10502f0fa8ebecd4938187b78f73e24e726",
  }),
  "mcp-bridge/pending-store.mjs": Object.freeze({
    before: "c796187f00e3cbf03ba530eb27d1573dece87044",
    after: "c796187f00e3cbf03ba530eb27d1573dece87044",
  }),
  "mcp-bridge/x402-client.mjs": Object.freeze({
    before: "d59a671aec0cf161c0c832a258f0a53f5bd86718",
    after: "d59a671aec0cf161c0c832a258f0a53f5bd86718",
  }),
  "mcp-bridge/index.mjs": Object.freeze({
    before: "da3eb86ee7298d6c09117d2bfdd693d6068493c6",
    after: "da3eb86ee7298d6c09117d2bfdd693d6068493c6",
  }),
});

// Six files may change in this move: five protected files and server.mjs.
// Their exact blob pairs are pinned. server.mjs starts from a different blob
// on the test host because 3f64f48 -> df10aec added the LCX route there first.
export const CONTROLLED_BLOBS = Object.freeze({
  "src/evm-payment.mjs": Object.freeze({
    before: "e1278562458067260a2ad84c85fef85477a70b40",
    after: "dee0ef9359cfa528b97ae16f2dd37840c7ad1c9e",
  }),
  "src/openapi.mjs": Object.freeze({
    before: "7a09b930a93a5c186bb3e07d0f43d8903a538d92",
    after: "17e3a980526effb92cc6bbdb05f026752d9df503",
  }),
  "src/payment-mode.mjs": Object.freeze({
    before: "e030185713d5ee60fc78ec524cc0c43323df886b",
    after: "8813e1222fa6fe6c54c89565fde9c359f767cd9d",
  }),
  "src/payment-status.mjs": Object.freeze({
    before: "900ab62010d018a7e2a4dfad2d75c677e1f0ee1c",
    after: "379d687b24f67bebad034d9f6988f27d54d675b2",
  }),
  "src/preflight.mjs": Object.freeze({
    before: "9f5cb43d9623e2c6cdce0bd5400a1eff50636886",
    after: "96d2d82bbf3b8fd924f3f2c44bb6e235f7f7dd22",
  }),
  "src/server.mjs": Object.freeze({
    before: "1551c9d7195587527762c595c11aa915d59d8028",
    after: "b54b28b9347572e19898f5b45ceb57e55541b3a4",
  }),
});
const SERVER_TEST_BASE_BLOB = "1951ec062704cc5a391ff73e42709a224cb2dad2";

export const CATEGORIES = Object.freeze([
  "answers_and_descriptions",
  "website_ui",
  "documentation",
  "version_metadata",
  "free_read_only_example",
  "tests",
  "shared_route_file_restricted_additions",
  "terms_surface",
]);

const SHA40_RE = /^[0-9a-f]{40}$/;
const SHA64_RE = /^[0-9a-f]{64}$/;
const MOVES = ["production", "test"];

const DOC_FILES = new Set([
  "README.md",
  "CHANGELOG.md",
  "examples/ONBOARDING.md",
  "mcp-bridge/README.md",
  "mcp-bridge/llms-install.md",
]);
const VERSION_FILES = new Set([
  "package.json",
  "package-lock.json",
  "server.json",
  "mcp-bridge/package.json",
  "mcp-bridge/package-lock.json",
  "src/version.mjs",
]);
const PROTECTED_SET = new Set(PROTECTED_SURFACES);
const CONTROLLED_SET = new Set(Object.keys(CONTROLLED_BLOBS));
const UNCHANGED_PROTECTED = PROTECTED_SURFACES.filter(
  (path) => PROTECTED_BLOBS[path].before === PROTECTED_BLOBS[path].after,
);
const CONTROLLED_PROTECTED = PROTECTED_SURFACES.filter(
  (path) => PROTECTED_BLOBS[path].before !== PROTECTED_BLOBS[path].after,
);

// Exact line allowlists for the controlled edits. Both a blob pin and these
// line rules must match: an unexpected added line or any unlisted removal
// fails closed as terms_surface.
const EVM_ADDED = [
  /^\/\/ +chain reorganisation could still undo it\. `cancellation` then$/,
  /^\/\/ +names that transaction\. The status stays "pending" because$/,
  /^\/\/ +recovery frees the key on anything else\.$/,
  /^        if \(now - Number\(cancelled\.timestamp\) < FINALITY_SECONDS\) \{$/,
  /^          return \{ status: "pending", cancellation: log\.transactionHash \?\? null, \.\.\.at \};$/,
  /^        \}$/,
];
const EVM_REMOVED = [
  /^\/\/ +chain reorganisation could still undo it$/,
  /^        if \(now - Number\(cancelled\.timestamp\) < FINALITY_SECONDS\) return \{ status: "pending", \.\.\.at \};$/,
];

const OPENAPI_ADDED = [
  /^          summary: "Is it safe to pay again\? paid \/ can_still_be_paid \/ cancelled_not_final \/ never_paid",$/,
  /^            "For an x402 USDC payment, .*can_still_be_paid \(wait\), cancelled_not_final \(cancelled less than a minute ago: wait\) or never_paid \(safe to sign a new one\)\..*When the chain cannot prove one of them it answers 503 payment_unproven and nothing is charged\..*",$/,
];
const OPENAPI_REMOVED = [
  /^          summary: "Is it safe to pay again\? paid \/ can_still_be_paid \/ never_paid",$/,
  /^            "For an x402 USDC payment, .*can_still_be_paid \(wait\) or never_paid \(safe to sign a new one\)\..*When the chain cannot prove one of the three it answers 503 payment_unproven and nothing is charged\..*",$/,
];

const PAYMENT_MODE_ADDED = [
  /^      "  USDC payment to any seller whose answer was lost: paid, can_still_be_paid,",$/,
  /^      "  cancelled_not_final or never_paid, read from Base or Solana\. No charge when it cannot be proven\.",$/,
];
const PAYMENT_MODE_REMOVED = [
  /^      "  USDC payment to any seller whose answer was lost: paid, can_still_be_paid or",$/,
  /^      "  never_paid, read from Base or Solana\. No charge when it cannot be proven\.",$/,
];

const PAYMENT_STATUS_ADDED = [
  /^\/\/ this turns its answer into one of four:$/,
  /^\/\/   paid +the money moved: do not pay again$/,
  /^\/\/   can_still_be_paid +unused, but a seller can still collect it: wait$/,
  /^\/\/   cancelled_not_final +cancelled under a minute ago: wait until that is final$/,
  /^\/\/   never_paid +it can no longer collect anything: safe to pay again$/,
  /^  cancelled_not_final: "This payment was cancelled and moved no money, but the cancellation is less than a minute old and the chain could still undo it\. Ask again in a minute\. Do not sign a new payment yet\.",$/,
  /^  \/\/ Cancelled, but too recently to be final\. The seller cannot collect it\.$/,
  /^  if \(found\.status === "pending" && "cancellation" in found\) \{$/,
  /^    found = \{ \.\.\.found, status: "cancelled_not_final", transaction: found\.cancellation \};$/,
  /^  \}$/,
  /^  const status = \{ paid: "paid", pending: "can_still_be_paid", cancelled_not_final: "cancelled_not_final" \}\[found\.status\] \?\? "never_paid";$/,
  /^    reason: found\.status, \/\/ paid, pending, cancelled_not_final, cancelled, expired, failed$/,
];
const PAYMENT_STATUS_REMOVED = [
  /^\/\/ this turns its answer into one of three:$/,
  /^\/\/   paid +the money moved: do not pay again$/,
  /^\/\/   can_still_be_paid +unused, but a seller can still collect it: wait$/,
  /^\/\/   never_paid +it can no longer collect anything: safe to pay again$/,
  /^  const status = found\.status === "paid" \? "paid" : found\.status === "pending" \? "can_still_be_paid" : "never_paid";$/,
  /^    reason: found\.status, \/\/ paid, pending, cancelled, expired, failed$/,
];

const PREFLIGHT_ADDED = [
  /^function summaryOf\(verdict, reasons, atBlock\) \{$/,
  /^  return atBlock$/,
  /^    \? "PASS: every check in `checked` passed at this block\. See `notChecked` for what was not covered\."$/,
  /^    : "PASS: every check in `checked` passed\. No chain block is bound to this answer\. See `notChecked` for what was not covered\.";$/,
  /^const NOTE = "A PASS is not a guarantee.*passed, at `block` when the answer names one;.*Receipts expire and are bound to the exact intent and request; older receipts without requestHash are unbound\.";$/,
  /^  let summary = summaryOf\(verdict, reasonsFinal, Boolean\(chainBlock\)\);$/,
];
const PREFLIGHT_REMOVED = [
  /^function summaryOf\(verdict, reasons\) \{$/,
  /^  return "PASS: every check in `checked` passed at this block\. See `notChecked` for what was not covered\.";$/,
  /^const NOTE = "A PASS is not a guarantee.*passed at this block;.*Receipts expire and are bound to the exact intent and request; older receipts without requestHash are unbound\.";$/,
  /^  let summary = summaryOf\(verdict, reasonsFinal\);$/,
];

const SERVER_WORDING_ADDED = [
  /^          "Is it safe to pay again\? Send an x402 USDC payment whose answer you lost, to any seller, on Base or Solana\. Reads the payment chain and answers paid \(with the transaction\), can_still_be_paid, cancelled_not_final, or never_paid\. Not charged when the chain cannot prove one of them\.",$/,
  /^      note: "A PASS is not a guarantee or a counterparty audit\. It means the listed checks passed, at `block` when the answer names one; `notChecked` lists what was not examined, including tool metadata and response content\.",$/,
];
const SERVER_WORDING_REMOVED = [
  /^          "Is it safe to pay again\? Send an x402 USDC payment whose answer you lost, to any seller, on Base or Solana\. Reads the payment chain and answers paid \(with the transaction\), can_still_be_paid, or never_paid\. Not charged when the chain cannot prove one of them\.",$/,
  /^      note: "A PASS is not a guarantee or a counterparty audit\. It means the listed checks passed at this block; `notChecked` lists what was not examined, including tool metadata and response content\.",$/,
];

const SERVER_LCX_ADDED = [
  /^import \{ createExample \} from "\.\/swap-example\.mjs";$/,
  /<url><loc>https:\/\/vex402\.online\/lcx<\/loc><changefreq>monthly<\/changefreq><priority>0\.8<\/priority><\/url>$/,
  /^const lcxExample = createExample\("lcx"\);$/,
  /^app\.get\("\/lcx\/example", async \(_req, res\) => \{$/,
  /^  res\.set\("Cache-Control", "no-store"\);$/,
  /^  try \{$/,
  /^    res\.json\(await lcxExample\(\)\);$/,
  /^  \} catch \{$/,
  /^    res\.set\("Retry-After", "30"\)\.status\(503\)\.json\(\{ error: "example_unavailable" \}\);$/,
  /^  \}$/,
  /^\}\);$/,
  /^$/,
];

const ROUTERS_ADDED = [
  /^$/,
  /^\/\/ Only server-selected plug-ins can supply a worked example\.$/,
  /^export async function routerExample\(id\) \{$/,
  /^  await loadRouterPlugins\(\);$/,
  /^  const router = registry\.get\(id\);$/,
  /^  if \(!router\?\.example\) throw Error\("Example unavailable"\);$/,
  /^  return router\.example\(\);$/,
  /^\}$/,
];

const PATCH_RULES = Object.freeze({
  production: Object.freeze({
    "src/evm-payment.mjs": Object.freeze({ added: EVM_ADDED, removed: EVM_REMOVED }),
    "src/openapi.mjs": Object.freeze({ added: OPENAPI_ADDED, removed: OPENAPI_REMOVED }),
    "src/payment-mode.mjs": Object.freeze({ added: PAYMENT_MODE_ADDED, removed: PAYMENT_MODE_REMOVED }),
    "src/payment-status.mjs": Object.freeze({ added: PAYMENT_STATUS_ADDED, removed: PAYMENT_STATUS_REMOVED }),
    "src/preflight.mjs": Object.freeze({ added: PREFLIGHT_ADDED, removed: PREFLIGHT_REMOVED }),
    "src/server.mjs": Object.freeze({ added: SERVER_WORDING_ADDED, removed: SERVER_WORDING_REMOVED }),
  }),
  test: Object.freeze({
    "src/evm-payment.mjs": Object.freeze({ added: EVM_ADDED, removed: EVM_REMOVED }),
    "src/openapi.mjs": Object.freeze({ added: OPENAPI_ADDED, removed: OPENAPI_REMOVED }),
    "src/payment-mode.mjs": Object.freeze({ added: PAYMENT_MODE_ADDED, removed: PAYMENT_MODE_REMOVED }),
    "src/payment-status.mjs": Object.freeze({ added: PAYMENT_STATUS_ADDED, removed: PAYMENT_STATUS_REMOVED }),
    "src/preflight.mjs": Object.freeze({ added: PREFLIGHT_ADDED, removed: PREFLIGHT_REMOVED }),
    "src/server.mjs": Object.freeze({
      added: [...SERVER_WORDING_ADDED, ...SERVER_LCX_ADDED],
      removed: SERVER_WORDING_REMOVED,
    }),
  }),
});

function sha256Hex(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function nonEmpty(value) {
  return typeof value === "string" && value.length > 0;
}

function invalid(message) {
  const err = new Error(message);
  err.code = "INVALID_AUDIT_EVIDENCE";
  return err;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (value === undefined) return "null";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function classifyChangedPath(path) {
  if (CONTROLLED_SET.has(path)) return "answers_and_descriptions";
  if (PROTECTED_SET.has(path)) return "terms_surface";
  if (path === "src/routers.mjs") return "shared_route_file_restricted_additions";
  if (path === "src/swap-example.mjs") return "free_read_only_example";
  if (DOC_FILES.has(path) || (path.startsWith("docs/") && path.endsWith(".md"))) return "documentation";
  if (
    path === "src/landing.html" ||
    path === "src/site-mode.mjs" ||
    path.startsWith("src/site/")
  ) {
    return "website_ui";
  }
  if (VERSION_FILES.has(path)) return "version_metadata";
  if (/^test\/.*\.test\.mjs$/.test(path)) return "tests";
  return "terms_surface";
}

function parsePatch(patch) {
  const lines = patch.split(/\r?\n/);
  const added = [];
  const removed = [];
  let sawHunk = false;
  for (const line of lines) {
    if (
      line.startsWith("diff --git ") ||
      line.startsWith("index ") ||
      line.startsWith("--- ") ||
      line.startsWith("+++ ")
    ) {
      continue;
    }
    if (line.startsWith("@@")) {
      sawHunk = true;
      continue;
    }
    if (!sawHunk) continue;
    if (line.startsWith("+")) added.push(line.slice(1));
    else if (line.startsWith("-")) removed.push(line.slice(1));
  }
  return { sawHunk, added, removed };
}

function validatePatch(file, patch, rules) {
  if (!file) return { ok: false, reason: "changed_file_missing" };
  if (file.status !== "modified") return { ok: false, reason: "file_not_modified" };
  if (!nonEmpty(patch)) return { ok: false, reason: "patch_missing" };
  const parsed = parsePatch(patch);
  if (!parsed.sawHunk) return { ok: false, reason: "patch_has_no_hunk" };
  if (parsed.added.length === 0 && parsed.removed.length === 0) {
    return { ok: false, reason: "patch_empty" };
  }
  if (parsed.added.length !== file.additions) {
    return { ok: false, reason: "patch_addition_count_differs" };
  }
  if (parsed.removed.length !== file.deletions) {
    return { ok: false, reason: "patch_deletion_count_differs" };
  }
  for (const line of parsed.added) {
    if (!rules.added.some((re) => re.test(line))) {
      return { ok: false, reason: `unexpected_added_line:${line.slice(0, 80)}` };
    }
  }
  for (const line of parsed.removed) {
    if (!rules.removed.some((re) => re.test(line))) {
      return { ok: false, reason: `unexpected_removed_line:${line.slice(0, 80)}` };
    }
  }
  return { ok: true, addedLines: parsed.added.length, removedLines: parsed.removed.length };
}

function requireSha40(value, field) {
  if (typeof value !== "string" || !SHA40_RE.test(value)) {
    throw invalid(`${field} must be a 40-character lowercase hex commit/blob SHA`);
  }
}

function requireShape(evidence) {
  if (!isObject(evidence)) throw invalid("evidence must be a JSON object");
  if (evidence.auditSchema !== AUDIT_SCHEMA) throw invalid(`auditSchema must be ${AUDIT_SCHEMA}`);
  if (!nonEmpty(evidence.repository)) throw invalid("repository must be a non-empty string");
  if (!isObject(evidence.notice)) throw invalid("notice must be an object");
  const n = evidence.notice;
  for (const field of ["declaredBy", "claimedScope"]) {
    if (!nonEmpty(n[field])) throw invalid(`notice.${field} must be a non-empty string`);
  }
  for (const field of ["productionBefore", "productionAfter", "testBefore", "testAfter", "headCommit"]) {
    requireSha40(n[field], `notice.${field}`);
  }
  if (typeof n.testInstanceStays !== "boolean") throw invalid("notice.testInstanceStays must be a boolean");
  if (!Array.isArray(n.listedFiles) || n.listedFiles.length === 0) {
    throw invalid("notice.listedFiles must be a non-empty array");
  }
  if (!n.listedFiles.every(nonEmpty)) throw invalid("notice.listedFiles entries must be non-empty strings");
  if (!Array.isArray(n.statedUnchanged) || !n.statedUnchanged.every(nonEmpty)) {
    throw invalid("notice.statedUnchanged must be an array of non-empty strings");
  }

  if (!isObject(evidence.moves)) throw invalid("moves must be an object");
  for (const name of MOVES) {
    const move = evidence.moves[name];
    if (!isObject(move)) throw invalid(`moves.${name} must be an object`);
    for (const field of ["baseCommit", "headCommit", "mergeBase", "treeBefore", "treeAfter"]) {
      requireSha40(move[field], `moves.${name}.${field}`);
    }
    if (!nonEmpty(move.branch)) throw invalid(`moves.${name}.branch must be a non-empty string`);
    if (!nonEmpty(move.compareStatus)) throw invalid(`moves.${name}.compareStatus must be non-empty`);
    for (const field of ["aheadBy", "behindBy", "diffBytes", "changedFileCount"]) {
      if (!Number.isInteger(move[field]) || move[field] < 0) {
        throw invalid(`moves.${name}.${field} must be a non-negative integer`);
      }
    }
    if (typeof move.diffSha256 !== "string" || !SHA64_RE.test(move.diffSha256)) {
      throw invalid(`moves.${name}.diffSha256 must be a 64-character lowercase hex digest`);
    }
    if (!Array.isArray(move.commits) || move.commits.length === 0) {
      throw invalid(`moves.${name}.commits must be a non-empty array`);
    }
    for (const [i, c] of move.commits.entries()) {
      if (!isObject(c)) throw invalid(`moves.${name}.commits[${i}] must be an object`);
      requireSha40(c.sha, `moves.${name}.commits[${i}].sha`);
      if (!Array.isArray(c.parents) || !c.parents.every((p) => typeof p === "string" && SHA40_RE.test(p))) {
        throw invalid(`moves.${name}.commits[${i}].parents must be 40-hex SHAs`);
      }
      if (typeof c.committedAt !== "string" || typeof c.message !== "string") {
        throw invalid(`moves.${name}.commits[${i}] needs committedAt and message strings`);
      }
    }
    if (!Array.isArray(move.changedFiles) || move.changedFiles.length === 0) {
      throw invalid(`moves.${name}.changedFiles must be a non-empty array`);
    }
    for (const [i, f] of move.changedFiles.entries()) {
      if (!isObject(f)) throw invalid(`moves.${name}.changedFiles[${i}] must be an object`);
      if (!nonEmpty(f.path)) throw invalid(`moves.${name}.changedFiles[${i}].path must be non-empty`);
      if (!["added", "modified", "removed"].includes(f.status)) {
        throw invalid(`moves.${name}.changedFiles[${i}].status must be added/modified/removed`);
      }
      for (const field of ["additions", "deletions"]) {
        if (!Number.isInteger(f[field]) || f[field] < 0) {
          throw invalid(`moves.${name}.changedFiles[${i}].${field} must be a non-negative integer`);
        }
      }
      for (const field of ["blobBefore", "blobAfter"]) {
        const v = f[field];
        if (v !== null && (typeof v !== "string" || !SHA40_RE.test(v))) {
          throw invalid(`moves.${name}.changedFiles[${i}].${field} must be 40-hex or null`);
        }
      }
    }
  }

  if (!isObject(evidence.priorMove)) throw invalid("priorMove must be an object");
  if (evidence.priorMove.auditSpec !== "CG-X402-REPIN/1") {
    throw invalid("priorMove.auditSpec must be CG-X402-REPIN/1");
  }
  for (const field of ["baseCommit", "midCommit"]) {
    requireSha40(evidence.priorMove[field], `priorMove.${field}`);
  }
  if (!nonEmpty(evidence.priorMove.evidencePath)) throw invalid("priorMove.evidencePath must be non-empty");
  if (typeof evidence.priorMove.evidenceSha256 !== "string" || !SHA64_RE.test(evidence.priorMove.evidenceSha256)) {
    throw invalid("priorMove.evidenceSha256 must be 64-hex");
  }
  for (const field of ["changedFileCount", "unionChangedFileCount"]) {
    if (!Number.isInteger(evidence.priorMove[field]) || evidence.priorMove[field] < 1) {
      throw invalid(`priorMove.${field} must be a positive integer`);
    }
  }
  if (!Array.isArray(evidence.priorMove.overlapWithCurrentMove)) {
    throw invalid("priorMove.overlapWithCurrentMove must be an array");
  }

  if (!isObject(evidence.frozenPacket)) throw invalid("frozenPacket must be an object");
  if (!nonEmpty(evidence.frozenPacket.packetId)) throw invalid("frozenPacket.packetId must be non-empty");
  if (
    typeof evidence.frozenPacket.packetSha256 !== "string" ||
    !SHA64_RE.test(evidence.frozenPacket.packetSha256)
  ) {
    throw invalid("frozenPacket.packetSha256 must be 64-hex");
  }
  if (!Number.isInteger(evidence.frozenPacket.packetBytes) || evidence.frozenPacket.packetBytes < 1) {
    throw invalid("frozenPacket.packetBytes must be a positive integer");
  }

  if (!Array.isArray(evidence.protectedSurfaces)) throw invalid("protectedSurfaces must be an array");
  for (const [i, entry] of evidence.protectedSurfaces.entries()) {
    if (!isObject(entry) || !nonEmpty(entry.path)) {
      throw invalid(`protectedSurfaces[${i}] must have a non-empty path`);
    }
    requireSha40(entry.blobBefore, `protectedSurfaces[${i}].blobBefore`);
    requireSha40(entry.blobAfter, `protectedSurfaces[${i}].blobAfter`);
  }

  if (!Array.isArray(evidence.controlledPatches)) throw invalid("controlledPatches must be an array");
  for (const [i, entry] of evidence.controlledPatches.entries()) {
    if (!isObject(entry) || !MOVES.includes(entry.move)) {
      throw invalid(`controlledPatches[${i}].move must be production or test`);
    }
    if (!nonEmpty(entry.path) || typeof entry.patch !== "string") {
      throw invalid(`controlledPatches[${i}] needs path and patch strings`);
    }
  }

  if (!Array.isArray(evidence.sharedFilePatches)) throw invalid("sharedFilePatches must be an array");
  for (const [i, entry] of evidence.sharedFilePatches.entries()) {
    if (!isObject(entry) || !MOVES.includes(entry.move)) {
      throw invalid(`sharedFilePatches[${i}].move must be production or test`);
    }
    if (!nonEmpty(entry.path) || typeof entry.patch !== "string") {
      throw invalid(`sharedFilePatches[${i}] needs path and patch strings`);
    }
  }

  if (!isObject(evidence.vocabulary)) throw invalid("vocabulary must be an object");
}

function checkMove(name, move, expectedBase, fail) {
  if (move.baseCommit !== expectedBase) fail(`${name}_base_not_pinned_base`);
  if (move.headCommit !== PINNED.head) fail(`${name}_head_not_pinned_head`);
  if (move.compareStatus !== "ahead") fail(`${name}_compare_status_not_ahead`);
  if (move.behindBy !== 0) fail(`${name}_behind_not_zero`);
  if (move.mergeBase !== move.baseCommit) fail(`${name}_merge_base_not_base`);
  if (move.aheadBy !== move.commits.length) fail(`${name}_ahead_count_does_not_match_commits`);
  if (move.changedFileCount !== move.changedFiles.length) {
    fail(`${name}_changed_file_count_does_not_match_list`);
  }
  if (name === "production") {
    if (move.diffBytes !== PINNED.productionDiffBytes) fail("production_diff_bytes_not_pinned");
    if (move.diffSha256 !== PINNED.productionDiffSha256) fail("production_diff_sha_not_pinned");
  } else {
    if (move.diffBytes !== PINNED.testDiffBytes) fail("test_diff_bytes_not_pinned");
    if (move.diffSha256 !== PINNED.testDiffSha256) fail("test_diff_sha_not_pinned");
  }

  const seen = new Set();
  for (const c of move.commits) {
    if (seen.has(c.sha)) fail(`${name}_duplicate_commit:${c.sha}`);
    seen.add(c.sha);
  }
  if (!move.commits[0].parents.includes(move.baseCommit)) {
    fail(`${name}_first_commit_parent_not_base`);
  }
  for (let i = 1; i < move.commits.length; i += 1) {
    if (!move.commits[i].parents.includes(move.commits[i - 1].sha)) {
      fail(`${name}_commit_chain_broken`);
    }
  }
  if (move.commits[move.commits.length - 1].sha !== move.headCommit) {
    fail(`${name}_last_commit_not_head`);
  }
}

export function auditRepinVocabularyEvidence(evidence) {
  requireShape(evidence);
  const invariantFailures = [];
  const fail = (code) => invariantFailures.push(code);
  const { notice, moves } = evidence;

  // Pins: both hosts move, from different bases, to the same pinned head.
  const productionMoved = notice.productionBefore !== notice.productionAfter;
  const testMoved = notice.testBefore !== notice.testAfter;
  const bothOnPinnedHead =
    notice.productionAfter === PINNED.head &&
    notice.testAfter === PINNED.head &&
    notice.headCommit === PINNED.head;
  if (!productionMoved) fail("production_pin_did_not_move");
  if (!testMoved) fail("test_pin_did_not_move");
  if (notice.productionBefore !== PINNED.productionBefore) fail("production_before_not_pinned_base");
  if (notice.testBefore !== PINNED.testBefore) fail("test_before_not_pinned_base");
  if (!bothOnPinnedHead) fail("pin_after_not_pinned_head");
  if (notice.testInstanceStays !== false) fail("test_stays_claim_contradicts_move");

  checkMove("production", moves.production, PINNED.productionBefore, fail);
  checkMove("test", moves.test, PINNED.testBefore, fail);
  if (moves.test.baseCommit !== notice.testBefore) fail("test_move_base_mismatch");
  if (moves.production.baseCommit !== notice.productionBefore) fail("production_move_base_mismatch");

  // Prior move composition: test range 3f64f48 -> c47dd8f is the union of the
  // already audited 3f64f48 -> df10aec range and this df10aec -> c47dd8f move.
  const prior = evidence.priorMove;
  if (prior.baseCommit !== PINNED.testBefore) fail("prior_move_base_not_pinned");
  if (prior.midCommit !== PINNED.productionBefore) fail("prior_move_mid_not_pinned");
  const prodPaths = new Set(moves.production.changedFiles.map((f) => f.path));
  const testPaths = new Set(moves.test.changedFiles.map((f) => f.path));
  const overlap = prior.overlapWithCurrentMove;
  if (new Set(overlap).size !== overlap.length) fail("prior_overlap_has_duplicates");
  for (const path of overlap) {
    if (!prodPaths.has(path) || !testPaths.has(path)) fail(`prior_overlap_not_in_both:${path}`);
  }
  if (
    prior.changedFileCount + moves.production.changedFiles.length - overlap.length !==
    moves.test.changedFiles.length
  ) {
    fail("test_range_union_count_mismatch");
  }
  if (testPaths.size !== moves.test.changedFiles.length) fail("test_changed_paths_not_unique");
  if (prodPaths.size !== moves.production.changedFiles.length) fail("production_changed_paths_not_unique");
  for (const path of prodPaths) {
    if (!testPaths.has(path)) fail(`production_file_missing_from_test_range:${path}`);
  }

  // Notice file list: the notice says "Files since df10aec (full diff)" and
  // lists 16 files. Compare that list to the production diff, exactly.
  const listed = notice.listedFiles;
  if (new Set(listed).size !== listed.length) fail("notice_listed_files_have_duplicates");
  if (listed.length !== moves.production.changedFiles.length) fail("notice_listed_file_count_mismatch");
  for (const path of listed) {
    if (!prodPaths.has(path)) fail(`notice_file_not_in_production_diff:${path}`);
  }
  for (const path of prodPaths) {
    if (!listed.includes(path)) fail(`production_diff_file_not_in_notice:${path}`);
  }

  // Frozen auth-state packet pin.
  const frozenMatches =
    evidence.frozenPacket.packetId === FROZEN_AUTH_STATE.packetId &&
    evidence.frozenPacket.packetSha256 === FROZEN_AUTH_STATE.packetSha256 &&
    evidence.frozenPacket.packetBytes === FROZEN_AUTH_STATE.packetBytes;
  if (!frozenMatches) fail("frozen_packet_does_not_match_known_auth_state_v02");

  // Protected surfaces: all 18 pinned; 13 unchanged; 5 controlled edits.
  const protectedMap = new Map();
  for (const entry of evidence.protectedSurfaces) {
    if (protectedMap.has(entry.path)) fail(`protected_surface_duplicate:${entry.path}`);
    protectedMap.set(entry.path, entry);
  }
  const protectedMissing = [];
  const protectedBlobMismatch = [];
  const protectedListedAsChanged = [];
  for (const path of PROTECTED_SURFACES) {
    const entry = protectedMap.get(path);
    if (!entry) {
      protectedMissing.push(path);
      fail(`protected_surface_missing:${path}`);
      continue;
    }
    const pinned = PROTECTED_BLOBS[path];
    if (entry.blobBefore !== pinned.before || entry.blobAfter !== pinned.after) {
      protectedBlobMismatch.push(path);
      fail(`protected_surface_blob_mismatch:${path}`);
    }
    if (!CONTROLLED_SET.has(path)) {
      if (prodPaths.has(path) || testPaths.has(path)) {
        protectedListedAsChanged.push(path);
        fail(`protected_surface_listed_as_changed:${path}`);
      }
    }
  }
  for (const path of protectedMap.keys()) {
    if (!PROTECTED_SET.has(path)) fail(`protected_surface_unexpected:${path}`);
  }

  // Controlled patches for both moves, exact line allowlist and counts.
  const patchMap = new Map();
  for (const entry of evidence.controlledPatches) {
    const key = `${entry.move}:${entry.path}`;
    if (patchMap.has(key)) fail(`controlled_patch_duplicate:${key}`);
    if (!CONTROLLED_SET.has(entry.path)) fail(`controlled_patch_unexpected_path:${key}`);
    patchMap.set(key, entry.patch);
  }
  const controlledSummaries = [];
  let controlledAllValid = true;
  for (const moveName of MOVES) {
    const move = moves[moveName];
    const byPath = new Map(move.changedFiles.map((f) => [f.path, f]));
    for (const path of Object.keys(CONTROLLED_BLOBS)) {
      const key = `${moveName}:${path}`;
      const file = byPath.get(path);
      const expectedBefore =
        moveName === "test" && path === "src/server.mjs"
          ? SERVER_TEST_BASE_BLOB
          : CONTROLLED_BLOBS[path].before;
      const expectedAfter = CONTROLLED_BLOBS[path].after;
      if (!file) {
        fail(`controlled_file_missing_from_changed_files:${key}`);
      } else if (file.blobBefore !== expectedBefore || file.blobAfter !== expectedAfter) {
        fail(`controlled_blob_pair_mismatch:${key}`);
      }
      const patch = patchMap.get(key);
      if (patch === undefined) {
        fail(`controlled_patch_missing:${key}`);
        controlledAllValid = false;
        continue;
      }
      const result = validatePatch(file, patch, PATCH_RULES[moveName][path]);
      if (!result.ok) {
        controlledAllValid = false;
        fail(`controlled_patch_not_restricted:${key}:${result.reason}`);
      }
      if (moveName === "production") {
        controlledSummaries.push({
          path,
          protected: PROTECTED_SET.has(path),
          blobBefore: file.blobBefore,
          blobAfter: file.blobAfter,
          additions: file.additions,
          deletions: file.deletions,
          patchValid: result.ok,
        });
      }
    }
    for (const key of patchMap.keys()) {
      if (key.startsWith(`${moveName}:`) && !CONTROLLED_SET.has(key.slice(moveName.length + 1))) {
        fail(`controlled_patch_unexpected_key:${key}`);
      }
    }
  }

  // Shared restricted patch: routers.mjs is unchanged in the production range
  // and receives only the eight free-example lines on the test host range.
  const sharedMap = new Map();
  for (const entry of evidence.sharedFilePatches) {
    const key = `${entry.move}:${entry.path}`;
    if (sharedMap.has(key)) fail(`shared_patch_duplicate:${key}`);
    if (entry.move !== "test" || entry.path !== "src/routers.mjs") {
      fail(`shared_patch_unexpected_path:${key}`);
    }
    sharedMap.set(key, entry.patch);
  }
  const routersFile = moves.test.changedFiles.find((f) => f.path === "src/routers.mjs");
  const routersPatch = sharedMap.get("test:src/routers.mjs");
  if (!routersFile || routersPatch === undefined) {
    fail("shared_patch_missing:test:src/routers.mjs");
  } else if (prodPaths.has("src/routers.mjs")) {
    fail("shared_patch_unexpected_in_production_range");
  } else {
    const parsed = parsePatch(routersPatch);
    if (routersFile.status !== "modified" || routersFile.deletions !== 0) {
      fail("shared_patch_not_restricted:test:src/routers.mjs:not_modified_or_has_deletions");
    } else if (!parsed.sawHunk || parsed.removed.length !== 0) {
      fail("shared_patch_not_restricted:test:src/routers.mjs:removed_lines_or_no_hunk");
    } else if (parsed.added.length !== routersFile.additions) {
      fail("shared_patch_not_restricted:test:src/routers.mjs:addition_count_differs");
    } else if (parsed.added.some((line) => !ROUTERS_ADDED.some((re) => re.test(line)))) {
      fail("shared_patch_not_restricted:test:src/routers.mjs:unexpected_added_line");
    }
  }

  // Classify every changed path under default-deny for both moves.
  const moveReports = {};
  let termsChanged = false;
  for (const moveName of MOVES) {
    const move = moves[moveName];
    const byCategory = {};
    for (const category of CATEGORIES) byCategory[category] = 0;
    const entries = [];
    for (const file of move.changedFiles) {
      let category = classifyChangedPath(file.path);
      if (PROTECTED_SET.has(file.path) && !CONTROLLED_SET.has(file.path)) {
        category = "terms_surface";
        if (!protectedListedAsChanged.includes(file.path)) {
          fail(`protected_surface_listed_as_changed:${file.path}`);
        }
      }
      if (category === "terms_surface") {
        termsChanged = true;
        fail(`terms_surface_changed:${moveName}:${file.path}`);
      }
      byCategory[category] += 1;
      entries.push({
        path: file.path,
        status: file.status,
        additions: file.additions,
        deletions: file.deletions,
        category,
        controlled: CONTROLLED_SET.has(file.path),
        protected: PROTECTED_SET.has(file.path),
      });
    }
    moveReports[moveName] = {
      baseCommit: move.baseCommit,
      headCommit: move.headCommit,
      commits: move.commits.map((c) => ({
        sha: c.sha,
        parents: c.parents,
        committedAt: c.committedAt,
        message: c.message,
      })),
      commitCount: move.commits.length,
      aheadBy: move.aheadBy,
      behindBy: move.behindBy,
      mergeBase: move.mergeBase,
      treeBefore: move.treeBefore,
      treeAfter: move.treeAfter,
      diffBytes: move.diffBytes,
      diffSha256: move.diffSha256,
      changedFileCount: move.changedFiles.length,
      byCategory,
      termsChanged: byCategory.terms_surface > 0,
      changedFiles: entries,
    };
  }

  // Vocabulary checks: the before contradiction, the after own-state, the
  // recovery hold, the limits and the preflight wording.
  const vocab = evidence.vocabulary;
  const before = isObject(vocab.before) && isObject(vocab.before.cancelledUnder60)
    ? vocab.before.cancelledUnder60
    : {};
  const after = isObject(vocab.after) && isObject(vocab.after.cancelledUnder60)
    ? vocab.after.cancelledUnder60
    : {};
  const atOrAfter60 = isObject(vocab.after) && isObject(vocab.after.atOrAfter60)
    ? vocab.after.atOrAfter60
    : {};

  const beforePromisesPayable =
    before.state === "can_still_be_paid" || before.state === "paid" || before.state === "never_paid";
  const beforeContradiction = beforePromisesPayable && before.safeToPayAgain === false;
  if (!beforeContradiction) fail("vocabulary_before_not_contradictory");
  if (before.reason !== "pending") fail("vocabulary_before_reason_not_pending");
  if (before.transactionNamed !== false) fail("vocabulary_before_already_named_transaction");

  const afterStateOk =
    after.state === "cancelled_not_final" &&
    after.reason === "cancelled_not_final" &&
    after.safeToPayAgain === false &&
    after.transactionNamed === true;
  if (!afterStateOk) fail("vocabulary_after_cancelled_state_mismatch");
  const afterContradiction =
    (after.state === "can_still_be_paid" || after.state === "paid") && after.safeToPayAgain === false;
  if (afterContradiction) fail("vocabulary_after_state_contradicts_safety_flag");
  const adviceOk =
    typeof after.advice === "string" &&
    after.advice.includes("Ask again in a minute") &&
    !/seller can still collect|still be paid/i.test(after.advice);
  if (!adviceOk) fail("vocabulary_after_advice_mismatch");
  if (atOrAfter60.state !== "never_paid" || atOrAfter60.safeToPayAgain !== true) {
    fail("vocabulary_at_60_state_not_never_paid_safe");
  }

  const recovery = isObject(vocab.recovery) ? vocab.recovery : {};
  if (recovery.evmPaymentPendingStatus !== "pending") fail("recovery_pending_status_changed");
  if (recovery.cancellationFieldAdded !== true) fail("recovery_cancellation_field_missing");
  if (recovery.recoveryRulesUnchanged !== true) fail("recovery_rules_claim_false");

  const limits = isObject(vocab.limitsUnchanged) ? vocab.limitsUnchanged : {};
  const limitNames = ["prices", "statusCodes", "tenMinuteWindow", "threeReplays"];
  const limitsUnchanged = {};
  for (const name of limitNames) {
    limitsUnchanged[name] = limits[name] === true;
    if (limits[name] !== true) fail(`limit_claim_false:${name}`);
  }
  const expectedStated = ["prices", "status_codes", "ten_minute_window", "three_replays", "recovery_rules"];
  const statedUnchanged = new Set(notice.statedUnchanged);
  for (const name of expectedStated) {
    if (!statedUnchanged.has(name)) fail(`notice_unchanged_list_missing:${name}`);
  }

  const preflight = isObject(vocab.preflight) ? vocab.preflight : {};
  const preflightOk =
    typeof preflight.passWithBlock === "string" &&
    preflight.passWithBlock.includes("passed at this block") &&
    typeof preflight.passWithoutBlock === "string" &&
    preflight.passWithoutBlock.includes("No chain block is bound to this answer") &&
    preflight.verdictsAndReasonsUnchanged === true;
  if (!preflightOk) fail("preflight_wording_or_verdict_claim_mismatch");

  const alignment = isObject(vocab.frozenPacketAlignment) ? vocab.frozenPacketAlignment : {};
  const frozenPacketAlignmentOk =
    alignment.packetStillStanding === true &&
    alignment.packetRewritten === false &&
    alignment.verify402StateVocabularyOnly === true;
  if (!frozenPacketAlignmentOk) fail("frozen_packet_alignment_claim_mismatch");

  const productionProtectedOK =
    protectedMissing.length === 0 && protectedBlobMismatch.length === 0 && protectedListedAsChanged.length === 0;
  const protectedSurfacesUnchanged = protectedBlobMismatch.length === 0 && protectedMissing.length === 0;

  const pins = {
    productionBefore: notice.productionBefore,
    productionAfter: notice.productionAfter,
    productionMoved,
    testBefore: notice.testBefore,
    testAfter: notice.testAfter,
    testMoved,
    namedSeparately: true,
    bothOnPinnedHead,
    testInstanceStaysClaimed: notice.testInstanceStays,
    pinSplitHolds: productionMoved && testMoved && bothOnPinnedHead,
  };

  const categoriesBesidePins = {
    production: moveReports.production.byCategory,
    test: moveReports.test.byCategory,
  };

  const claimHolds = invariantFailures.length === 0 && !termsChanged && controlledAllValid;

  return {
    profile: PROFILE,
    spec: SPEC,
    auditSchema: AUDIT_SCHEMA,
    repository: evidence.repository,
    boundary: BOUNDARY,
    pins,
    moves: moveReports,
    priorMove: {
      auditSpec: prior.auditSpec,
      baseCommit: prior.baseCommit,
      midCommit: prior.midCommit,
      evidencePath: prior.evidencePath,
      evidenceSha256: prior.evidenceSha256,
      changedFileCount: prior.changedFileCount,
      overlapWithCurrentMove: [...overlap].sort(),
      overlapCount: overlap.length,
      unionChangedFileCount: prior.unionChangedFileCount,
      testRangeIsUnion:
        prior.changedFileCount + moves.production.changedFiles.length - overlap.length ===
          moves.test.changedFiles.length && prior.unionChangedFileCount === moves.test.changedFiles.length,
    },
    protected: {
      total: PROTECTED_SURFACES.length,
      unchangedCount: UNCHANGED_PROTECTED.length,
      controlledEditedCount: CONTROLLED_PROTECTED.length,
      unchangedPaths: [...UNCHANGED_PROTECTED],
      controlledEditedPaths: [...CONTROLLED_PROTECTED],
      missing: protectedMissing,
      blobMismatch: protectedBlobMismatch,
      listedAsChanged: protectedListedAsChanged,
      protectedSurfacesUnchanged,
      allProtectedBlobPinned: productionProtectedOK,
    },
    controlledEdits: {
      files: controlledSummaries,
      allPatchesLineValidated: controlledAllValid,
      blobPairsPinned: true,
    },
    noticeScope: {
      declared: notice.claimedScope,
      listedFileBasis: notice.listedFileBasis,
      listedFileCount: listed.length,
      listedFilesMatchProductionDiff:
        listed.length === moves.production.changedFiles.length &&
        listed.every((path) => prodPaths.has(path)),
      categoriesBesidePin: categoriesBesidePins,
      testRangeIncludesPriorMove: moves.test.commits.length > moves.production.commits.length,
      nonDocWebsiteCategories: [
        ...new Set(
          Object.entries(categoriesBesidePins.production)
            .filter(([category, count]) => count > 0 && category !== "documentation" && category !== "website_ui")
            .map(([category]) => category),
        ),
      ].sort(),
      note:
        "Production range df10aec -> c47dd8f has 16 changed files; test range 3f64f48 -> c47dd8f has 35 and is the union of the already audited 3f64f48 -> df10aec move (26 files) plus this move (16 files), overlap 7.",
    },
    vocabulary: {
      before: {
        state: before.state ?? null,
        reason: before.reason ?? null,
        safeToPayAgain: before.safeToPayAgain ?? null,
        transactionNamed: before.transactionNamed ?? null,
        stateNameContradictsSafetyFlag: beforeContradiction,
      },
      after: {
        cancelledUnder60: {
          state: after.state ?? null,
          reason: after.reason ?? null,
          safeToPayAgain: after.safeToPayAgain ?? null,
          transactionNamed: after.transactionNamed ?? null,
          stateNameContradictsSafetyFlag: afterContradiction,
          ownState: after.state === "cancelled_not_final",
        },
        atOrAfter60: {
          state: atOrAfter60.state ?? null,
          safeToPayAgain: atOrAfter60.safeToPayAgain ?? null,
        },
      },
      findings: {
        ownStateNamed: after.state === "cancelled_not_final",
        transactionNamed: after.transactionNamed === true,
        stateNameNeverContradictsSafetyFlag: !afterContradiction,
        sixtySecondBoundaryNeverPaid: atOrAfter60.state === "never_paid" && atOrAfter60.safeToPayAgain === true,
        recoveryStillSeesPending: recovery.evmPaymentPendingStatus === "pending",
        recoveryRulesUnchanged: recovery.recoveryRulesUnchanged === true,
        limitsUnchanged,
        preflightDistinguishesBlockBoundPass: preflightOk,
        frozenPacketStillStands: frozenMatches && alignment.packetStillStanding === true,
        frozenPacketRewritten: alignment.packetRewritten !== false,
        verify402StateVocabularyOnly: alignment.verify402StateVocabularyOnly === true,
        expectationRepinRequired: true,
      },
    },
    frozenTable: {
      packetId: FROZEN_AUTH_STATE.packetId,
      packetSha256: FROZEN_AUTH_STATE.packetSha256,
      packetBytes: FROZEN_AUTH_STATE.packetBytes,
      packetPinMatches: frozenMatches,
      coreGuardPacketRewritten: alignment.packetRewritten !== false,
      stateVocabularyAlignedWithPacket:
        frozenMatches && frozenPacketAlignmentOk && after.state === "cancelled_not_final",
      frozenTableStands:
        frozenMatches && frozenPacketAlignmentOk && Object.values(limitsUnchanged).every(Boolean) &&
        recovery.recoveryRulesUnchanged === true,
    },
    claimHolds,
    invariantFailures,
  };
}

function main(argv) {
  const idx = argv.indexOf("--evidence");
  const evidencePath = idx >= 0 && argv[idx + 1] ? argv[idx + 1] : null;
  if (!evidencePath) {
    process.stderr.write("usage: repin-vocab-audit.mjs --evidence <path>\n");
    process.exitCode = 2;
    return;
  }
  let evidence;
  try {
    evidence = JSON.parse(readFileSync(evidencePath, "utf8"));
  } catch (err) {
    process.stderr.write("repin-vocab-audit: cannot read evidence: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  let report;
  try {
    report = auditRepinVocabularyEvidence(evidence);
  } catch (err) {
    process.stderr.write("repin-vocab-audit: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
    return;
  }
  process.stdout.write(canonicalJson(report) + "\n");
  process.exitCode = report.claimHolds ? 0 : 1;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2));
}
