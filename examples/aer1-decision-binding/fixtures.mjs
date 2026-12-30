// Shared synthetic fixture builder for prove.mjs and the integration test.
// Everything here is a clearly labelled synthetic test fixture: fresh Ed25519 key,
// not a real execution, not a real Zambo receipt. No real pack files are read or copied.
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { canonicalJson, sha256 } from "./emit.mjs";

export const RESULT_TEXT = "BTC-USD spot price 91234.50 (synthetic fixture)";
// Reserved IDs for synthetic fixtures only; never a real Zambo receipt or pair ID.
export const SYNTHETIC_RECEIPT_ID = "5a17e71c-0000-4000-8000-000000000001";
export const SYNTHETIC_PAIR_ID = "5a17e71c-0000-4000-8000-000000000002";
export const SYNTHETIC_PROVENANCE_CLASS = "SYNTHETIC_TEST_FIXTURE";
export const DEMO_PROVENANCE_CLASS = "DEMO_PAIR_OVER_PROVIDED_RECEIPT";
const TOOL_VERSION = "0.0.0-synthetic";
const PAIR_TOOL = "bind_authorization_decision_to_execution_receipt";

// Builds a synthetic execution receipt bound to the decision's tool_call. The optional
// flags let tests tamper with or omit the maker attribution.
export function syntheticReceipt(
  decision,
  {
    execArgs = decision.tool_call.arguments,
    resultText = RESULT_TEXT,
    tamperSignature = false,
    omitAttribution = false,
    keys = null,
  } = {}
) {
  const { publicKey, privateKey } = keys || generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const tool = { name: decision.tool_call.name, scope: "trial_or_pass", version: TOOL_VERSION };
  const execPayload = {
    caller: { id: "sha256:" + "1".repeat(64), type: "session" },
    issuer_claims: { provenance_class: SYNTHETIC_PROVENANCE_CLASS },
    output: { text: resultText },
    receipt_schema_version: "0.4",
    side_effects: { external: false, financial: false },
    tool,
  };
  const canonicalBytes = Buffer.from(canonicalJson(execPayload), "utf8");
  const outputHash = sha256(canonicalBytes);
  const receipt = {
    id: SYNTHETIC_RECEIPT_ID,
    canonical_bytes: canonicalBytes.toString("base64"),
    canonical_byte_length: canonicalBytes.length,
    output_hash: outputHash,
    receipt_schema_version: "0.4",
    tool: tool.name,
    tool_context: { name: tool.name, scope: tool.scope, version: tool.version },
    provenance: { request: execArgs, source: "synthetic.test.fixture" },
  };
  if (!omitAttribution) {
    const thumb = createHash("sha256")
      .update(canonicalJson({ crv: "Ed25519", kty: "OKP", x: jwk.x }))
      .digest("base64url");
    const commitment =
      `{"profile":"aer1-attribution/1","receipt_id":${JSON.stringify(receipt.id)},` +
      `"output_hash":${JSON.stringify(outputHash)},"caller_scope":"trial_or_pass",` +
      `"key_thumbprint":${JSON.stringify(thumb)}}`;
    const digest = createHash("sha256").update(Buffer.from(commitment, "utf8")).digest();
    const sig = sign(null, digest, privateKey);
    if (tamperSignature) sig[0] ^= 0x01;
    receipt.attribution = {
      profile: "aer1-attribution/1",
      alg: "Ed25519",
      key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
      key_thumbprint: thumb,
      signature: sig.toString("base64url"),
    };
  }
  return receipt;
}

// Full zambo_execution.json-shaped wrapper around the synthetic receipt.
export function syntheticZamboExecution(
  decision,
  {
    execArgs = decision.tool_call.arguments,
    resultText = RESULT_TEXT,
    note = "SYNTHETIC TEST FIXTURE — not a real execution",
    ...receiptOptions
  } = {}
) {
  return {
    note,
    receipt: syntheticReceipt(decision, { execArgs, resultText, ...receiptOptions }),
    result_text: resultText,
    session_goal_named_decision_id: decision.id,
  };
}

// Pair record citing {id, output_hash} for the decision and the execution receipt in
// both inputs and outputs.
export function pairRecord({
  decision,
  decisionHash,
  receipt,
  resultText = RESULT_TEXT,
  provenanceClass = SYNTHETIC_PROVENANCE_CLASS,
}) {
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
    id: SYNTHETIC_PAIR_ID,
    provenance_class: provenanceClass,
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
