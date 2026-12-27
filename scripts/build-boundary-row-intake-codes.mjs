#!/usr/bin/env node
/**
 * build-boundary-row-intake-codes.mjs — writes the frozen Appendix A packet
 * and the appendix section in docs/BOUNDARY-ROW-INTAKE.md from the single
 * source examples/three-way-boundary/row-intake-codes.mjs.
 *
 * Usage:
 *   node scripts/build-boundary-row-intake-codes.mjs [--write]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ISSUE_CODES, ISSUE_CODES_APPENDIX } from "../examples/three-way-boundary/row-intake-codes.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(REPO, "spec", "boundary-row-intake-issue-codes-v1.json");
const DOC = join(REPO, "docs", "BOUNDARY-ROW-INTAKE.md");
const START = "<!-- ISSUE-CODES:START -->";
const END = "<!-- ISSUE-CODES:END -->";

const sorted = [...ISSUE_CODES].sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
const codes = sorted.map((c) => ({ code: c.code, scope: c.scope, meaning: c.meaning }));
const appendix = {
  ...ISSUE_CODES_APPENDIX,
  status: "DRAFT_FROZEN_FOR_REVIEW",
  date: "2026-12-27",
  source: "examples/three-way-boundary/row-intake-codes.mjs",
  note:
    "Published vocabulary for CG-BOUNDARY-ROW-INTAKE/1. Codes are shared names for local pre-flight and review; a code names a shape or annotation failure, not a truth verdict. VERIFIED != SAFE; PASS != SAFE.",
  count: codes.length,
  by_scope: codes.reduce((acc, c) => {
    acc[c.scope] = (acc[c.scope] ?? 0) + 1;
    return acc;
  }, {}),
  codes,
};

const jsonText = JSON.stringify(appendix, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(OUT, jsonText, "utf8");

const scopeTitle = { input: "Input", packet: "Packet", row: "Row", self_test: "Self-test" };
const rows = codes.map((c) => `| \`${c.code}\` | ${scopeTitle[c.scope] ?? c.scope} | ${c.meaning} |`);
const block = [
  START,
  "## Appendix A - Issue codes (published vocabulary)",
  "",
  `**Appendix packet:** \`spec/boundary-row-intake-issue-codes-v1.json\` (\`${ISSUE_CODES_APPENDIX.appendix_id}\`) - ${codes.length} codes.`,
  "",
  "The gate emits named codes, never unlabelled booleans. A row author can pre-flight locally against these names; a reviewer can cite a code instead of re-describing the failure. `node examples/three-way-boundary/row-intake.mjs --codes` prints this list, and `--codes --json` prints it as JSON.",
  "",
  "A code names a shape or annotation failure. It is not a truth verdict: intake does not run participant code, call a mirror, or call a row true.",
  "",
  "| Code | Scope | Meaning |",
  "|---|---|---|",
  ...rows,
  END,
].join("\n");

if (process.argv.includes("--write")) {
  const doc = readFileSync(DOC, "utf8");
  if (!doc.includes(START) || !doc.includes(END)) {
    process.stderr.write("docs/BOUNDARY-ROW-INTAKE.md is missing ISSUE-CODES markers\n");
    process.exit(2);
  }
  const next = doc.slice(0, doc.indexOf(START)) + block + doc.slice(doc.indexOf(END) + END.length);
  writeFileSync(DOC, next, "utf8");
}

const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
process.stdout.write(
  JSON.stringify(
    {
      packetPath: OUT,
      packetBytes: Buffer.byteLength(jsonText, "utf8"),
      packetSha256: sha(jsonText),
      codeCount: codes.length,
      byScope: appendix.by_scope,
      docBlockBytes: Buffer.byteLength(block, "utf8"),
    },
    null,
    2,
  ) + "\n",
);
