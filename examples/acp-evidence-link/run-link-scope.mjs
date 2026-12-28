#!/usr/bin/env node
/**
 * Runnable: classify ACP #340 evidence links by scope, offline.
 * Reproduce: node examples/acp-evidence-link/run-link-scope.mjs
 */
import { classifyPack } from "./link-scope.mjs";

const result = classifyPack();
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
if (!result.all_outcomes_as_expected) {
  console.error("ACP #340 LINK SCOPE: UNEXPECTED OUTCOME");
  process.exitCode = 1;
}
