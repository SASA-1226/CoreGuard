#!/usr/bin/env node
/**
 * Runnable: named digest-representation rows and the refId-chain fixture, offline.
 * Reproduce: node examples/acp-evidence-link/run-digest-basis.mjs
 */
import { verifyDigestBasis } from "./digest-basis.mjs";

const result = verifyDigestBasis();
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
if (!result.all_outcomes_as_expected) {
  console.error("ACP #340 DIGEST BASIS: UNEXPECTED OUTCOME");
  process.exitCode = 1;
}
