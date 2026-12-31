/**
 * proof-systems.mjs — CG-ZK/1 proof-system layer (PROOF-SYSTEM AGNOSTIC).
 *
 * Why this file exists: CG-ZK/1 must not be welded to one proving system. A
 * circuit, a prover and a verifier are an ADAPTER behind a versioned contract;
 * the protocol speaks only that contract. Swapping Groth16 for PLONK/Halo2 or a
 * STARK-based system must be an adapter change, never a protocol redesign.
 *
 * HONEST BOUNDARY (read before trusting any name here):
 *   - `GROTH16`, `PLONK_HALO2` and `STARK` remain names only: `NOT_BUILT`, no
 *     circuit, no prover, no verifier, `measurements: null`, `conforms: false`.
 *   - `SIGMA_PSL_MODP14` is BUILT: a transparent-setup Fiat-Shamir PSL policy
 *     circuit for ONE statement (PRIVATE_SPENDING_LIMITS / spend <= limit)
 *     in `psl-policy-circuit.mjs`. The circuit binds the committed policy
 *     limit and the receipt, includes 64-bit range proofs for spend, limit and
 *     their difference (closing modular wrap), and recomputes the domain digest
 *     inside the statement. It is self-reviewed only; the protocol stays
 *     RESEARCH and no claim above RESEARCH is allowed. Its measurements live in
 *     `research/zk/psl-policy-measurements.json`, produced by the benchmark
 *     script, not typed here.
 *   - `measurements: null` on an unbuilt entry is load-bearing: no proof size,
 *     prover time, verifier time, memory or setup-cost number is invented.
 *   - A registered id means the protocol has a contract slot for that system;
 *     only `conforms: true` plus a passing verify path means a backend exists.
 *
 * `PROOF_SYSTEMS` is the protocol registry; `PROOF_SYSTEM_IDS` keeps the three
 * unbuilt research systems first so the conformance corpus (which indexes into
 * the list) stays byte-stable.
 */

import { SIGMA_PSL_SYSTEM_ID, SIGMA_PSL_ADAPTER_VERSION, pslVerificationKey, verifyPolicyProof } from "./psl-policy-circuit.mjs";

export const PROOF_SYSTEM_ADAPTER_SCHEMA = "CG-ZK/1/PSA/0.1";

/**
 * The contract any future proving system must satisfy to be usable by the
 * envelope layer. These are the ONLY things the protocol is allowed to assume;
 * everything else is adapter-internal.
 */
export const PROOF_SYSTEM_ADAPTER_CONTRACT = Object.freeze([
  { field: "id", kind: "string", required: true },
  { field: "adapterVersion", kind: "string", required: true },
  { field: "setupModel", kind: "enum", required: true },
  { field: "proofEncoding", kind: "string", required: true },
  { field: "publicInputEncoding", kind: "string", required: true },
  { field: "verificationKeyId", kind: "string", required: true },
  { field: "verify", kind: "function", required: true },
]);

/** Setup models differ in what they demand from the world — and in risk. */
export const SETUP_MODELS = Object.freeze([
  "PER_CIRCUIT_TRUSTED_SETUP",
  "UNIVERSAL_OR_UPDATABLE_SETUP",
  "TRANSPARENT_SETUP",
]);

/**
 * The three systems the research phase compares. Each one is a NAME ONLY.
 * `status: "NOT_BUILT"` and `measurements: null` are load-bearing: they stop
 * any consumer from reading a table row as a capability.
 */
export const PROOF_SYSTEMS = Object.freeze({
  GROTH16: Object.freeze({
    id: "GROTH16",
    family: "SNARK",
    setupModel: "PER_CIRCUIT_TRUSTED_SETUP",
    status: "NOT_BUILT",
    adapterVersion: null,
    verificationKeyId: null,
    proofEncoding: null,
    publicInputEncoding: null,
    measurements: null,
    notes: "Small proofs / fast verification are the advertised trade-off; every number must be measured by us, not quoted as fact.",
  }),
  PLONK_HALO2: Object.freeze({
    id: "PLONK_HALO2",
    family: "SNARK",
    setupModel: "UNIVERSAL_OR_UPDATABLE_SETUP",
    status: "NOT_BUILT",
    adapterVersion: null,
    verificationKeyId: null,
    proofEncoding: null,
    publicInputEncoding: null,
    measurements: null,
    notes: "Circuit-friendly and setup-flexible; recursion story and tooling maturity are open research questions for us.",
  }),
  STARK: Object.freeze({
    id: "STARK",
    family: "STARK",
    setupModel: "TRANSPARENT_SETUP",
    status: "NOT_BUILT",
    adapterVersion: null,
    verificationKeyId: null,
    proofEncoding: null,
    publicInputEncoding: null,
    measurements: null,
    notes: "Transparent setup; post-quantum resistance is a property of the chosen hash/field instantiation, never of the word 'STARK'.",
  }),
  [SIGMA_PSL_SYSTEM_ID]: Object.freeze({
    id: SIGMA_PSL_SYSTEM_ID,
    family: "SIGMA_NIZK",
    setupModel: "TRANSPARENT_SETUP",
    // BUILT and self-reviewed for ONE statement (PRIVATE_SPENDING_LIMITS PSL
    // policy circuit). Protocol status stays RESEARCH; no independent review, no
    // claim above RESEARCH.
    status: "BUILT",
    adapterVersion: SIGMA_PSL_ADAPTER_VERSION,
    verificationKeyId: pslVerificationKey().id,
    proofEncoding: "CG-ZK/1/sigma-psl/proof/0.1 (JSON; points and scalars as 512-char lowercase hex)",
    publicInputEncoding: "CG-ZK/1/sigma-psl/public-inputs/0.2 (canonical JSON; policy + receipt documents, PSL document commitments, six-field domain, amount commitments)",
    measurements: null,
    verify: verifyPolicyProof,
    covers: Object.freeze(["PRIVATE_SPENDING_LIMITS/spend-within-policy-limit (committed limit, receipt binding, 64-bit range and order)"]),
    doesNotCover: Object.freeze(["PRIVATE_EXECUTION_VERIFICATION", "PRIVATE_AGENT_AUTHORIZATION", "on-chain verification", "recursive aggregation", "SHA-256-in-circuit document hashing (PSL uses algebraic in-circuit document commitments instead)"]),
    notes: "Transparent-setup Fiat-Shamir PSL policy circuit over RFC 3526 MODP-14: policy and receipt documents are algebraic MODP-14 commitments opened by Schnorr proofs inside the proof (no verifier-side document SHA-256), three 64-bit range proofs enforce spend <= limit, and the domain digest is recomputed inside the statement. Real prover + verifier + verification key; self-reviewed only. Measured numbers live in research/zk/psl-policy-measurements.json, not in this registry.",
  }),
});

export const PROOF_SYSTEM_IDS = Object.freeze(Object.keys(PROOF_SYSTEMS));

/** Pure lookup. Unknown id → null (the caller decides fail-closed, never default). */
export function getProofSystem(id) {
  if (typeof id !== "string") return null;
  return Object.prototype.hasOwnProperty.call(PROOF_SYSTEMS, id) ? PROOF_SYSTEMS[id] : null;
}

/**
 * Contract conformance for one proof system. Today this is always `conforms:
 * false` with the missing contract fields named — that is the honest result,
 * and a future adapter must make it flip by adding the fields, not by adding a
 * flag.
 */
export function proofSystemConformance(id) {
  const system = getProofSystem(id);
  if (!system) {
    return Object.freeze({
      id: typeof id === "string" ? id : null,
      registered: false,
      conforms: false,
      status: "UNKNOWN",
      missing: PROOF_SYSTEM_ADAPTER_CONTRACT.filter((f) => f.required).map((f) => f.field),
      reason: "proof system is not registered in PROOF_SYSTEMS; fail-closed",
    });
  }
  const missing = PROOF_SYSTEM_ADAPTER_CONTRACT
    .filter((f) => f.required)
    .filter((f) => system[f.field] === null || system[f.field] === undefined)
    .map((f) => f.field);
  return Object.freeze({
    id: system.id,
    registered: true,
    conforms: missing.length === 0,
    status: system.status,
    missing,
    reason: missing.length === 0
      ? "adapter satisfies the CG-ZK/1 proof-system contract"
      : `adapter is not implemented; missing ${missing.length} contract field(s)`,
  });
}

/** Registry view used by CLIs, tests and docs — never a capability claim. */
export function proofSystemRegistry() {
  return PROOF_SYSTEM_IDS.map((id) => {
    const c = proofSystemConformance(id);
    return {
      id,
      family: PROOF_SYSTEMS[id].family,
      setupModel: PROOF_SYSTEMS[id].setupModel,
      status: PROOF_SYSTEMS[id].status,
      adapterVersion: PROOF_SYSTEMS[id].adapterVersion,
      measurements: PROOF_SYSTEMS[id].measurements,
      conforms: c.conforms,
      missing: c.missing,
    };
  });
}
