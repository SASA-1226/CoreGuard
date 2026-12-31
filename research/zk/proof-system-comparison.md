# CG-ZK/1 — Proof-System Comparison (decision input, not a decision)

**Status**: RESEARCH · **Parent**: [`spec/CG-ZK-1.md`](../../spec/CG-ZK-1.md)
**Registry**: [`packages/zk-privacy/proof-systems.mjs`](../../packages/zk-privacy/proof-systems.mjs)

**Reading rule**: this file contains one measured result of ours, the verifier-cost breakdown in [`psl-verifier-breakdown.json`](psl-verifier-breakdown.json). It contains no measured result for any of the three candidate systems; where a number is missing it says `NOT MEASURED`. Quoting a library's README into a customer deck is how a benchmark becomes a lie; the benchmark plan (`circuit-benchmark-plan.md`) exists to replace every blank cell with our own measurement.

---

## 1. The three candidates

| Dimension | Groth16-class | PLONK / Halo2-class | STARK-class |
|---|---|---|---|
| Setup model | per-circuit trusted setup | universal or updatable setup | transparent setup |
| Proof size | typically smallest | larger than Groth16 | largest of the three |
| Verification cost | typically lowest | moderate | highest |
| Prover cost | high | high | highest (hash-heavy) |
| Circuit flexibility | low; new circuit → new ceremony | high; reusable setup | high |
| Recursion / aggregation | possible, needs care | mature tooling story | natural fit |
| Post-quantum posture | depends on curve (not PQ by default) | depends on curve (not PQ by default) | plausible with a PQ-safe hash/field choice — a property of the instantiation, never of the acronym |
| Tooling maturity (our assessment) | mature, narrow | mature, more flexible | maturing quickly |
| Ceremony risk | highest (per circuit) | lower (one setup, many circuits) | lowest (none) |
| Our measurement of the three candidates | `NOT MEASURED` | `NOT MEASURED` | `NOT MEASURED` |

None of the qualitative cells above is a benchmark. They are selection criteria, and every one of them must be re-checked against our own circuit.

---

## 2. What actually decides it for CG-ZK/1

The decision is not "which is fastest". It is ordered by what the protocol needs:

1. **Binding inside the circuit.** Whichever system lets us constrain the six domain fields cleanly and cheaply wins points, because envelope-only binding is bypassable (threat TM-01).
2. **Three small circuits, not one giant one.** We need PEV, PSL and PAA. A system that makes three focused circuits cheap to maintain beats one that makes a universal circuit easy.
3. **Ceremony honesty.** If we choose a trusted setup, our published artifacts must survive a reviewer. If we cannot commit to that, choose transparency even at a size cost.
4. **Verifier cost on the target chains.** An on-chain verifier that costs more than the transaction it guards is a non-starter on Stellar/Soroban and on EVM.
5. **Aggregation path.** Recursive aggregation is the only way verification cost stops scaling with operation count for an agent that acts thousands of times. It is a Phase-later requirement, but the choice must not foreclose it.
6. **Post-quantum trajectory.** Not a purchase criterion today; a reason to prefer a design whose hash/field choice can migrate.

---

## 3. Measured verifier breakdown for the built SIGMA backend

The built `SIGMA_PSL_MODP14` backend (circuit `cgzk1/psl-policy/modp14/0.3.0`) was profiled on one host over the pre-registered minimum of 30 verifier runs. Source: [`research/zk/psl-verifier-breakdown.json`](psl-verifier-breakdown.json), command `node scripts/zk-psl-verifier-breakdown.mjs --write --runs 30`, node `v24.22.1`, proof `602,840` bytes, same proof verified 30 times.

| Verifier cost category | Calls | p50 ms | p95 ms | Share of verifier p50 |
|---|---:|---:|---:|---:|
| Fixed-base `H` exponentiation | 388 | 2,456.333 | 2,640.110 | 51.7% |
| Fixed-base `G` exponentiation | 2 | 15.986 | 20.566 | 0.3% |
| Variable-base exponentiation | 384 | 2,217.216 | 2,360.295 | 46.7% |
| Modular inverse (`x^(p-2)`) | 3 | 51.289 | 60.207 | 1.1% |
| Hashing, parsing and products | — | 14.578 | 17.010 | 0.3% |
| **Total verifier** | **777 modpows** | **4,751.914** | **5,087.659** | **100%** |

Fixed-base exponentiation is the largest cost: `390` of `777` modular exponentiations, `2,472.319 ms` p50 combined, `52.0%` of verifier p50. Fixed-base `H` alone is the dominant category at `51.7%`. The same pre-registered thresholds apply with no new threshold: proof size `602,840 > 4,096` bytes and verifier time `4,751.914 > 100` ms, so the judged verdict is `REJECT`.

The count is structural: three ranges × 64 bits = 192 bit checks, each with two fixed-base `H` powers and two variable-base powers. A precomputed fixed-base table can reduce the constant cost of the 390 fixed-base powers, but it cannot remove the linear bit checks or the 384 variable-base powers. Even a three-fold cut of fixed-base cost leaves the verifier well above `100 ms` and leaves the proof above `4,096` bytes. This is why the next step is a succinct proof system, not a constant-factor speedup of the sigma verifier.

## 4. Next proving-system choice (DEC-ZK-035)

**Choice**: evaluate a PLONK/Halo2-class system (`PLONK_HALO2`) as the first next prototype. Keep `GROTH16` as the proof-size and verifier-time comparator if a per-circuit ceremony can be published. Defer `STARK` to a post-quantum requirement. All three stay `NOT_BUILT` with `null` measurements.

**Why this choice follows from the breakdown**: the verifier misses the `100 ms` and `4,096`-byte thresholds because sigma verification is linear in the 192 bit checks, not because one constant can be tuned. A succinct system makes verifier work depend on the circuit, not on the number of range bits. PLONK/Halo2 also offers a universal/updatable setup for the three focused circuits (`PEV`, `PSL`, `PAA`) and a credible aggregation path, which are decision criteria above. Groth16 has smaller proofs and lower verifier cost but needs a separate trusted ceremony per circuit. STARK has transparent setup but the largest proofs, which is the wrong trade against a `4,096`-byte threshold unless post-quantum safety becomes a requirement.

This is a choice of what to prototype next, not a support or acceptance claim. Each candidate must still produce its own 30-run row under the same pre-registered thresholds.

## 5. Cost model (what we will measure, in what units)

| Metric | Unit | Why it decides something |
|---|---|---|
| Proof size | bytes | on-chain storage and calldata cost |
| Prover time | ms, p50/p95 | agent latency budget |
| Verifier time (native) | ms | server-side verification throughput |
| Verifier cost (on-chain) | instructions / gas | whether on-chain verification is viable at all |
| Peak prover memory | MiB | whether an agent host can run it |
| Setup time / artifact size | minutes / MiB | ceremony practicality |
| Constraint count per family | count | reviewability and future flexibility |

Every number is published with: hardware, node/toolchain version, circuit version, and the exact command. A number without those four is not evidence.

---

## 6. Provisional posture (revisable, recorded as `DEC-ZK-001..003` and `DEC-ZK-035`)

- **No system is named in the protocol.** The envelope and adapter contract keep every system behind a versioned adapter.
- **Next prototype**: `PLONK_HALO2` first, `GROTH16` comparator, `STARK` deferred (`DEC-ZK-035`, based on the measured breakdown above).
- **Keep Groth16 in the registry** for deployments where proof size dominates and the ceremony can be published properly.
- **Never present the choice as "supporting" a system.** Registration is a reserved name; support means `conforms: true`, which no unbuilt entry has.

---

## 7. What would change this posture

| Signal | Effect |
|---|---|
| our own benchmark shows a transparent system is affordable on Soroban and EVM | transparent becomes the default |
| ceremony artifacts cannot be published credibly | trusted-setup systems barred from claims above RESEARCH |
| recursion becomes a hard requirement from a real integrator | systems with weak aggregation lose |
| a PQ requirement appears in a regulated deployment | hash/field choice becomes the deciding axis |

*End of proof-system comparison — RESEARCH; one built-backend verifier breakdown is measured, no candidate system is measured.*
