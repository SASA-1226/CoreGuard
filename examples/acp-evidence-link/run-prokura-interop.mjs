#!/usr/bin/env node
/**
 * Runnable cross-check: CoreGuard verifies Prokura's ACP #340 evidence_links
 * interop fixture pack from prokura-verify PR #41 (commit e65da76) offline.
 *
 * Reproduce: node examples/acp-evidence-link/run-prokura-interop.mjs
 */
import { verifyProkuraPack } from "./prokura-interop.mjs";

const result = verifyProkuraPack();
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
if (!result.all_match) {
  console.error("PROKURA ACP #340 CROSS-CHECK: DISAGREEMENT");
  process.exitCode = 1;
}
