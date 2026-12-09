# TAS Implementation and Claim Matrix

**Status:** Repository evidence index  
**Version:** 0.1.0  
**Purpose:** Prevent an implementation, test, or cryptographic primitive from
being promoted beyond its demonstrated scope.

## Claim labels

- **Implemented:** Code exists for the described behavior.
- **Tested:** Automated tests execute the behavior in a bounded environment.
- **Independently verified:** An external clean-room result or reviewer
  establishes the claim.
- **Proposed:** The repository defines or drafts behavior but it is not
  complete or authoritative.
- **Aspirational:** A project goal, not present evidence.
- **Not established:** The repository has no adequate evidence for the claim.

## Matrix

| Capability | Implementation | Evidence | Label | Missing for upgrade |
|---|---|---|---|---|
| Canonical admission payload | `schemas/tas.admissibility-decision.v1.schema.json` | Schema tests | Implemented / Tested | Independently authenticated authority and epoch |
| Fail-closed runtime dispatch | `sovereign_runtime.py` | `tests/test_sovereign_runtime.py` | Implemented / Tested | Live external deployment |
| Replay-safe local escrow | `tas_conformance.py` | `tests/test_tas_conformance.py` | Implemented / Tested | Durable distributed replay and crash/recovery evidence |
| Arithmetic conformance | `run_vectors.py`, `lean/Main.lean`, `lean/Reaction.lean` | Vector tests and workflow | Implemented / Tested | Independent clean-room verification |
| SMT proof reconstruction | `smt_verifier.py`, `lean/Smt.lean` | `tests/test_smt_verifier.py` | Proposed / Partially tested | Full Lean build, independent implementation, audit |
| Protected-effect reconciliation | `protected_effects.py` | `tests/test_protected_effects.py` | Implemented / Tested | Complete protected-writer inventory |
| Wake receipt continuity | `wake_chain.py` | Wake/Auth and bridge tests | Implemented / Tested | Authenticated key custody and external witness log |
| HARC | Existing field designs only | No canonical implementation | Proposed | SMT verdict binding, real human keys, replay and revocation tests |
| Origin/G0 | `genesis_anchor.py` | Local derivation code | Implemented / Not established externally | Signed genesis, identity binding, trusted ancestry |
| Public authority/G3 | None | None | Not established | Mandate, delegation, scope, expiry and consent records |
| Public deployment/G4 | Docker/workflow configuration | Build configuration | Proposed / Not deployed | Reproducible run, qualification, authorization and rollback |
| Public accountability/G5 | Public documentation and campaign proposal | Repository documents | Proposed | Operating independent review, appeal and incident process |

## Review checklist

Before changing a claim label:

- [ ] Cite the exact implementation or receipt.
- [ ] Identify the pinned commit.
- [ ] Identify the test or independent verifier.
- [ ] State the exact boundary and exclusions.
- [ ] Separate integrity, authenticity, authority, and legitimacy.
- [ ] Do not replace an absent deployment or governance record with successful
  unit tests.
