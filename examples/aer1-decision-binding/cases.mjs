// Runs the 34-case emitter conformance fixture (cases.json) against emit.mjs.
// Each valid case must emit the pinned canonical byte length and output_hash; each
// rejection case must fail with the named DecisionError code.
//
// Usage: node examples/aer1-decision-binding/cases.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, decide, DecisionError } from "./emit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(fs.readFileSync(path.join(HERE, "cases.json"), "utf8"));

let failed = 0;
let emitted = 0;
let rejected = 0;
for (const c of fixture.cases) {
  let line = "";
  if (c.expect.ok) {
    try {
      const { bytes, outputHash } = decide(c.request);
      const text = bytes.toString("utf8");
      const canonicalRoundTrip = text === canonicalJson(JSON.parse(text));
      const noTrailingNewline = bytes[bytes.length - 1] !== 0x0a && !(bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf);
      const ok = bytes.length === c.expect.bytes && outputHash === c.expect.output_hash && canonicalRoundTrip && noTrailingNewline;
      if (ok) emitted++;
      else failed++;
      line = `${ok ? "OK" : "FAIL"} ${c.id} ${c.title} -> ${outputHash} (${bytes.length} bytes)`;
    } catch (e) {
      failed++;
      line = `FAIL ${c.id} ${c.title} -> unexpected ${e.code || e.name}: ${e.message}`;
    }
  } else {
    try {
      decide(c.request);
      failed++;
      line = `FAIL ${c.id} ${c.title} -> expected ${c.expect.error}, but emitted a record`;
    } catch (e) {
      const ok = e instanceof DecisionError && e.code === c.expect.error;
      if (ok) rejected++;
      else failed++;
      line = `${ok ? "OK" : "FAIL"} ${c.id} ${c.title} -> rejected ${e.code || e.name}`;
    }
  }
  console.log(line);
}

if (failed > 0 || fixture.cases.length !== 34 || emitted + rejected !== 34) {
  console.log(`AER1-DECISION-EMITTER: FAIL (${failed} failed of ${fixture.cases.length} cases)`);
  process.exit(1);
}
console.log(`AER1-DECISION-EMITTER: OK (34 cases: ${emitted} emitted, ${rejected} rejected)`);
