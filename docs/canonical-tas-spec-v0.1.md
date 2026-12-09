# TAS Canonical Technical Specification v0.1

**Status:** Normative for repository-local behavior; **not** an externally
authenticated release or governance specification.  
**Version:** 0.1.0  
**Scope:** The Python and Lean implementation in this repository.

This document distinguishes implemented behavior, tested behavior, proposed
behavior, and aspirational claims. It does not convert repository control,
cryptographic signatures, or project-controlled CI into external authority,
deployment authorization, or public legitimacy.

## 1. Canonical claim status

| Claim | Status | Repository evidence |
|---|---|---|
| Safe-mode execution is artifact-producing and ledgered | Tested | `codex_tas_runner.py`, `artifact_guard.py`, `tests/test_*` |
| Admissibility decisions are fail-closed | Implemented and tested | `sovereign_runtime.py`, `admission_gate.py`, `tests/test_sovereign_runtime.py`, `tests/test_admission_gate.py` |
| Protected effects require prepared evidence and reconciliation | Implemented and tested | `protected_effects.py`, `tests/test_protected_effects.py` |
| WakeChain continuity is hash-linked and replay-checkable | Implemented and tested | `wake_chain.py`, `tests/test_wake_auth.py`, `tests/test_human_api_bridge.py` |
| SQLite allocation transitions are replay-safe in the local escrow implementation | Implemented and tested | `tas_conformance.py`, `tests/test_tas_conformance.py` |
| The repository has a complete 256-level SMT proof reference | Proposed implementation; audit required | `smt_verifier.py`, `tests/test_smt_verifier.py`, `architecture/the-lock.mdx` |
| A₀ genesis is externally authenticated | Not established | `genesis_anchor.py` derives self-generated values |
| The complete system has complete mediation | Designed, not proved | `docs/ioc-runway.md` and protected-state writer inventory work remain incomplete |
| The system is publicly or legally authorized | Not established | No public mandate or accountable governance receipt is stored in this repository |
| A live public deployment exists | Not established | This repository provides build and local verification artifacts, not deployment authorization |

## 2. Normative vocabulary

The following terms have repository-local meanings:

- **Candidate:** A proposed operation or state transition, not permission.
- **Authority:** External permission binding a specific actor and scope to an
  operation. The presence of a signature does not establish this relationship.
- **Capability:** The right to attempt an operation under a kernel-held
  capability model. Capability never implies authority.
- **Admissible:** A decision that passes every explicitly configured invariant
  and cryptographic precondition in the implementing component.
- **Refusal:** A terminal, auditable result in which protected operational state
  does not advance.
- **Witness:** Persisted evidence about a decision or effect. A witness hash is
  integrity evidence, not signer identity.
- **Epoch:** A declared trust configuration whose key and freshness evidence
  must be authenticated independently.
- **Canonical encoding:** The exact byte or JSON serialization required to
  reproduce a digest. `canonical_json()` uses UTF-8, sorted object keys, compact
  separators, and no non-finite values.
- **Protected state:** State that must not change outside the implementing
  mediation boundary. The boundary is versioned and must be enumerated
  independently of prose claims.

## 3. Admission invariant

A transition is admissible only if all applicable predicates pass:

```text
Admissible(P) :=
  SchemaValid(P)
  ∧ LineageValid(P)
  ∧ ReplayValid(P)
  ∧ SignatureValid(P)
  ∧ AuthorityEvidenceValid(P)
  ∧ SMTRevocationValid(P)
  ∧ EffectInvariantValid(P)
```

Any missing, malformed, stale, expired, ambiguous, or indeterminate evidence
returns a refusal. A refusal must not advance persistent operational state.

### Split-state rule

```text
ΔO = 0
ΔΓ >= 0
```

- `ΔO` is operational protected-state change.
- `ΔΓ` is the append-only evidentiary timeline change, when the witness
  implementation successfully records the refusal.
- An implementation defect or unavailable durable witness is a defect or
  indeterminate result, not a successful refusal.

## 4. Required wire and state contracts

### 4.1 Admissibility decision

The JSON schema at
`schemas/tas.admissibility-decision.v1.schema.json` is the repository-local
wire contract. Implementations must verify every field before execution and
must not infer authority from runtime-local configuration.

### 4.2 SMT proof

`architecture/the-lock.mdx` is the draft normative contract for
`OURSPACE-SMT-SHA256-V1`. Required rules are:

1. Derive capability key `K_C = SHA256(DOM_INDEX || L(I) || L(C))`.
2. Decode a 32-byte value, 32-byte mask, and exactly `popcount(M) * 32`
   packed siblings.
3. Reject explicit default siblings and all malformed or trailing data.
4. Traverse depth 0 through 255 with LSB-first key and mask bit numbering.
5. Compare the reconstructed root with a separately authenticated epoch root.
6. Return `VERIFIED`, `REVOKED`, `INVALID`, `UNVERIFIED`, or
   `INDETERMINATE`.

This implementation remains subject to independent review and compiled
Lean/Python conformance results. The presence of the Python reference does not
itself demonstrate that all software paths use it.

### 4.3 Wake and receipt chains

Wake-chain state must preserve sequence continuity and bind receipt preimages
to their canonical fields. Hash continuity establishes receipt integrity; it
does not authenticate a human or public authority absent a separate
authenticated identity binding.

### 4.4 Local escrow

`tas_conformance.py` requires:

- an initialized account;
- a trusted epoch-key map supplied by a caller;
- an expected account balance and state version;
- a nonce not previously consumed;
- canonical allocation totals within the supported numeric bounds.

The configured SMT root is caller-supplied trust configuration. It is not
derived from or authenticated by the authorization statement.

## 5. Implementation status by module

| Module | Implemented scope | Verified scope | Known boundary |
|---|---|---|---|
| `admission_gate.py` | Admission envelope and lineage evaluation | Focused unit tests | External authority sources are configured or simulated by callers |
| `tas_conformance.py` | Local settlement and SQLite escrow | Conformance tests | Not a distributed ledger or complete protocol implementation |
| `sovereign_runtime.py` | Decision verification and closed action dispatch | Runtime unit tests and schema tests | Does not establish origin-key ownership or authority |
| `protected_effects.py` | Reconciliation and refusal/latch behavior | Protected-effect tests | Path coverage is not an inventory of every repository writer |
| `wake_chain.py` | Hash-linked provenance marks | Wake-chain tests | HMAC/signature keys remain deployment configuration |
| `human_api_bridge.py` | Scoped command receipt and replay checks | Bridge tests | Intent fingerprints are not proof of subjective human intent |
| `smt_verifier.py` | Python capability-index and proof reconstruction | Focused unit tests | Independent implementation and audit required |
| `lean/Smt.lean` | Structural proof decoder | Build status not established locally | Full reconstruction and KAT coverage are incomplete |
| `genesis_anchor.py` | Deterministic local anchor derivation | Module tests where present | Stub/self-generated values; no external authentication |

## 6. Complete-mediation boundary

This repository may claim mediation only within the exact boundary covered by:

1. protected-state operations and call sites reviewed by an A0 writer
   inventory;
2. the implementation of that inventory;
3. the runtime and test surfaces observed by conformance execution;
4. crash and replay behavior exercised under an explicit test harness.

The current repository does **not** establish complete mediation over:

- native extensions;
- shell scripts;
- databases outside reviewed transaction code;
- external services or callbacks;
- operating-system interfaces;
- hardware;
- private repositories or off-GitHub artifacts.

Any future Complete Mediation claim must name this boundary, the pinned
revision, the inventory receipt, and the independent verification method.

## 7. Verification and release requirements

A release claim requires:

- a pinned immutable commit;
- reproducible container build and run evidence;
- passing repository tests;
- passing independent Lean/Python conformance vectors;
- a deterministic protected-state writer inventory;
- an authenticated inventory receipt;
- signed epoch and origin receipts;
- key-custody and delegation evidence;
- deployment and rollback authorization;
- independent assurance of the claimed scope.

Passing CI alone demonstrates controlled automated tests. It does not
establish independent verification or authorization.
