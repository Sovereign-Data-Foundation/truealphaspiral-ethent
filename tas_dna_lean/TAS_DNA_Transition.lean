/-!
# TrueAlphaSpiral (`TAS_DNA`) State-Transition Specification (v2)
Target: Lean 4.11 Core (`Init` only, zero `sorry`).
Proves:
  1. Historical immutability    : Γ_n ≼ Γ_{n+1} (≺ on non-crash steps)
  2. Valid Genesis preservation : [g] ≼ Γ_n ∧ ValidGenesis env g
  3. Operational accountability : ΔO ≠ 0 → Committed (headDigest Γ_n) (hashOp O_{n+1}) e
  4. Replay & chain consistency : ValidLineage env Γ_n O_n ∧ replayFromGenesis env Γ_n = some O_n
  5. Refusal integrity          : rejection/halt → ΔO = 0 ∧ Γ_n ≺ Γ_{n+1} ∧ tip receipt durable
  6. HALT absorption            : m = HALT ∧ ¬authRecovery → m' = HALT ∧ ΔO = 0
  7. Endpoint non-injectivity   : ∃ reachable s₁ s₂, π_O s₁ = π_O s₂ ∧ DistinctHistories Γ₁ Γ₂
                                  (prefix-consistent, NOT equivocation)
-/

namespace TrueAlphaSpiral.DNA

universe u

/-! ## Prefix Ordering & History Distinctions -/

def IsPrefix {α : Type u} (xs ys : List α) : Prop :=
  ∃ tail, ys = xs ++ tail

def StrictPrefix {α : Type u} (xs ys : List α) : Prop :=
  IsPrefix xs ys ∧ xs.length < ys.length

infixl:50 " ≼ " => IsPrefix
infixl:50 " ≺ " => StrictPrefix

theorem isPrefix_refl {α : Type u} (xs : List α) : xs ≼ xs :=
  ⟨[], by simp⟩

theorem isPrefix_trans {α : Type u} {xs ys zs : List α}
    (h1 : xs ≼ ys) (h2 : ys ≼ zs) : xs ≼ zs := by
  rcases h1 with ⟨t1, rfl⟩
  rcases h2 with ⟨t2, rfl⟩
  exact ⟨t1 ++ t2, by simp [List.append_assoc]⟩

theorem isPrefix_append_singleton {α : Type u} (xs : List α) (x : α) :
    xs ≼ xs ++ [x] :=
  ⟨[x], rfl⟩

theorem strictPrefix_append_singleton {α : Type u} (xs : List α) (x : α) :
    xs ≺ xs ++ [x] := by
  refine ⟨isPrefix_append_singleton xs x, ?_⟩
  simp [List.length_append]

theorem getLast?_append_singleton {α : Type u} (xs : List α) (x : α) :
    (xs ++ [x]).getLast? = some x := by
  induction xs with
  | nil => rfl
  | cons _ as ih =>
      cases as with
      | nil => rfl
      | cons _ _ => exact ih

theorem getLast?_ne_nil {α : Type u} (y : α) (ys : List α) :
    ∃ last, (y :: ys).getLast? = some last := by
  induction ys generalizing y with
  | nil => exact ⟨y, rfl⟩
  | cons z _ ih => exact ih z

/-! ## Core State, Events, and External Trust Boundary -/

inductive Mode where
  | RUN
  | HALT
  deriving DecidableEq, Repr

inductive EventKind where
  | genesis
  | commit
  | refusal
  | haltBreach
  | recovery
  deriving DecidableEq, Repr

structure Event (Digest Payload : Type u) where
  kind        : EventKind
  prevHead    : Option Digest
  postOpHash  : Digest
  payload     : Payload
  eventDigest : Digest
  deriving DecidableEq, Repr

structure State (Op Digest Payload : Type u) where
  op      : Op
  lineage : List (Event Digest Payload)
  mode    : Mode
  deriving DecidableEq, Repr

/-- Operational endpoint projection: π_O(S) = O. -/
def piO {Op Digest Payload : Type u} (s : State Op Digest Payload) : Op :=
  s.op

/-- Distinct histories: sequences differ (may still be prefix-consistent). -/
def DistinctHistories {Digest Payload : Type u}
    (γ₁ γ₂ : List (Event Digest Payload)) : Prop :=
  γ₁ ≠ γ₂

/-- Equivocation: conflicting forks sharing a Genesis anchor where neither is a prefix of the other. -/
def Equivocation {Digest Payload : Type u}
    (γ₁ γ₂ : List (Event Digest Payload)) : Prop :=
  ∃ g, [g] ≼ γ₁ ∧ [g] ≼ γ₂ ∧ ¬(γ₁ ≼ γ₂) ∧ ¬(γ₂ ≼ γ₁)

theorem equivocation_implies_distinct {Digest Payload : Type u}
    {γ₁ γ₂ : List (Event Digest Payload)}
    (h : Equivocation γ₁ γ₂) : DistinctHistories γ₁ γ₂ := by
  rcases h with ⟨_, _, _, h12, _⟩
  intro hEq
  subst hEq
  exact h12 (isPrefix_refl _)

/-- Digest of the current tip event in lineage Γ, if non-empty. -/
def headDigest {Digest Payload : Type u}
    (γ : List (Event Digest Payload)) : Option Digest :=
  γ.getLast?.map (·.eventDigest)

def chainHead {Digest Payload : Type u}
    (prev : Option Digest) (γ : List (Event Digest Payload)) : Option Digest :=
  match γ.getLast? with
  | none      => prev
  | some last => some last.eventDigest

theorem chainHead_none_eq_headDigest {Digest Payload : Type u}
    (γ : List (Event Digest Payload)) :
    chainHead none γ = headDigest γ := by
  unfold chainHead headDigest
  cases γ.getLast? <;> rfl

theorem chainHead_cons {Digest Payload : Type u} (prev : Option Digest)
    (x : Event Digest Payload) (rest : List (Event Digest Payload)) :
    chainHead prev (x :: rest) = chainHead (some x.eventDigest) rest := by
  cases rest with
  | nil => rfl
  | cons y ys =>
      rcases getLast?_ne_nil y ys with ⟨last, hLast⟩
      change (match (y :: ys).getLast? with
        | none => prev
        | some last => some last.eventDigest) =
        (match (y :: ys).getLast? with
        | none => some x.eventDigest
        | some last => some last.eventDigest)
      rw [hLast]

private theorem headDigest_cons_eq_chainHead {Digest Payload : Type u}
    (g : Event Digest Payload) (es : List (Event Digest Payload)) :
    headDigest (g :: es) = chainHead (some g.eventDigest) es := by
  rw [← chainHead_none_eq_headDigest, chainHead_cons]

/-- External environment / A_root parameters, including Genesis validity and payload round-trip law. -/
structure Env (Op Input Digest Payload Auth : Type u) where
  hashOp       : Op → Digest
  sealEvent    : EventKind → Option Digest → Digest → Payload → Digest
  admits       : State Op Digest Payload → Input → Auth → Bool
  isRootBreach : State Op Digest Payload → Input → Auth → Bool
  authRecovery : State Op Digest Payload → Input → Auth → Bool
  applyOp      : Op → Input → Op
  mkPayload    : Input → Auth → Payload
  extractInput : Payload → Input
  extract_mk   : ∀ inp auth, extractInput (mkPayload inp auth) = inp
  genesisOp    : Event Digest Payload → Op
  genesisValid : Event Digest Payload → Bool

def mkSealedEvent {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (kind : EventKind)
    (prev : Option Digest)
    (opHash : Digest)
    (payload : Payload) : Event Digest Payload :=
  { kind        := kind
    prevHead    := prev
    postOpHash  := opHash
    payload     := payload
    eventDigest := env.sealEvent kind prev opHash payload }

/-- Genesis admissibility: ties the root event to external root policy, kind, and op digest. -/
def ValidGenesis {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (g : Event Digest Payload) : Prop :=
  g.kind = .genesis ∧
  g.prevHead = none ∧
  env.genesisValid g = true ∧
  g.eventDigest = env.sealEvent g.kind g.prevHead g.postOpHash g.payload ∧
  g.postOpHash = env.hashOp (env.genesisOp g)

/-- Admissible initial state anchored by a valid Genesis event. -/
def ValidInitial {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (s₀ : State Op Digest Payload)
    (g : Event Digest Payload) : Prop :=
  s₀.lineage = [g] ∧
  s₀.op = env.genesisOp g ∧
  ValidGenesis env g

/-- Commitment predicate binding an event to the prior head and post-state digest. -/
def Committed {Digest Payload : Type u}
    (prev : Option Digest) (d : Digest) (e : Event Digest Payload) : Prop :=
  e.prevHead = prev ∧ e.postOpHash = d

/-! ## Replay Semantics & Chained Lineage Consistency -/

def replayStep {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (acc : Op) (e : Event Digest Payload) : Op :=
  match e.kind with
  | .commit => env.applyOp acc (env.extractInput e.payload)
  | _       => acc

/-- Independent operational reconstruction from Γ alone. -/
def replayFromGenesis {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (γ : List (Event Digest Payload)) : Option Op :=
  match γ with
  | []      => none
  | g :: es =>
      match g.kind with
      | .genesis => some (es.foldl (replayStep env) (env.genesisOp g))
      | _        => none

/-- Inductive validity of a suffix chain: hash links, event seals, and post-state digests
    all match deterministic replay from (prev, op). -/
inductive ValidChain {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth) :
    Option Digest → Op → List (Event Digest Payload) → Op → Prop where
  | nil {prev op} : ValidChain env prev op [] op
  | cons {prev op e rest finalOp}
      (hPrev : e.prevHead = prev)
      (hSeal : e.eventDigest = env.sealEvent e.kind e.prevHead e.postOpHash e.payload)
      (hOpH  : e.postOpHash = env.hashOp (replayStep env op e))
      (hRest : ValidChain env (some e.eventDigest) (replayStep env op e) rest finalOp) :
      ValidChain env prev op (e :: rest) finalOp

theorem ValidChain.snoc {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {prev : Option Digest} {op midOp : Op}
    {xs : List (Event Digest Payload)} {e : Event Digest Payload}
    (hC : ValidChain env prev op xs midOp)
    (hPrev : e.prevHead = chainHead prev xs)
    (hSeal : e.eventDigest = env.sealEvent e.kind e.prevHead e.postOpHash e.payload)
    (hOpH  : e.postOpHash = env.hashOp (replayStep env midOp e)) :
    ValidChain env prev op (xs ++ [e]) (replayStep env midOp e) := by
  revert hPrev hSeal hOpH
  induction hC with
  | nil =>
      intro hPrev hSeal hOpH
      exact ValidChain.cons hPrev hSeal hOpH ValidChain.nil
  | cons hPrevX hSealX hOpHX _ ih =>
      intro hPrev hSeal hOpH
      rw [chainHead_cons] at hPrev
      exact ValidChain.cons hPrevX hSealX hOpHX (ih hPrev hSeal hOpH)

theorem ValidChain.snoc_eq {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {prev : Option Digest} {op midOp finalOp : Op}
    {xs : List (Event Digest Payload)} {e : Event Digest Payload}
    (hC : ValidChain env prev op xs midOp)
    (hFinal : replayStep env midOp e = finalOp)
    (hPrev : e.prevHead = chainHead prev xs)
    (hSeal : e.eventDigest = env.sealEvent e.kind e.prevHead e.postOpHash e.payload)
    (hOpH  : e.postOpHash = env.hashOp finalOp) :
    ValidChain env prev op (xs ++ [e]) finalOp := by
  subst hFinal
  exact hC.snoc hPrev hSeal hOpH

theorem ValidChain.replay_eq {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {prev : Option Digest} {op finalOp : Op}
    {xs : List (Event Digest Payload)}
    (hC : ValidChain env prev op xs finalOp) :
    xs.foldl (replayStep env) op = finalOp := by
  induction hC with
  | nil => rfl
  | cons _ _ _ _ ih => exact ih

/-- Full lineage validity: begins with an admissible Genesis anchor followed by a valid chain
    whose replay reproduces `finalOp`. -/
def ValidLineage {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (γ : List (Event Digest Payload)) (finalOp : Op) : Prop :=
  ∃ g es, γ = g :: es ∧
          ValidGenesis env g ∧
          ValidChain env (some g.eventDigest) (env.genesisOp g) es finalOp

theorem validLineage_implies_replay {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {γ : List (Event Digest Payload)} {finalOp : Op}
    (hVL : ValidLineage env γ finalOp) :
    replayFromGenesis env γ = some finalOp := by
  rcases hVL with ⟨g, es, rfl, hGen, hChain⟩
  have hKind : g.kind = .genesis := hGen.1
  simp [replayFromGenesis, hKind, ValidChain.replay_eq hChain]

theorem validInitial_implies_validLineage {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {s₀ : State Op Digest Payload} {g : Event Digest Payload}
    (hInit : ValidInitial env s₀ g) :
    ValidLineage env s₀.lineage s₀.op := by
  rcases hInit with ⟨hγ, hOp, hGen⟩
  exact ⟨g, [], hγ, hGen, hOp ▸ ValidChain.nil⟩

/-! ## Outputs and Transition Relation -/

inductive Output (Digest Payload : Type u) where
  | committed (receipt : Event Digest Payload)
  | rejected  (receipt : Event Digest Payload)
  | halted    (receipt : Event Digest Payload)
  | recovered (receipt : Event Digest Payload)
  | crashedUncommitted
  deriving DecidableEq, Repr

def isRejectionOutput {Digest Payload : Type u} : Output Digest Payload → Prop
  | .rejected _ => True
  | .halted _   => True
  | _           => False

inductive Step {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth) :
    State Op Digest Payload → Input → Auth →
    State Op Digest Payload → Output Digest Payload → Prop where
  | commit {s inp auth op' e}
      (hMode     : s.mode = .RUN)
      (hNoBreach : env.isRootBreach s inp auth = false)
      (hAdmit    : env.admits s inp auth = true)
      (hOp       : op' = env.applyOp s.op inp)
      (hE        : e = mkSealedEvent env .commit (headDigest s.lineage)
                         (env.hashOp op') (env.mkPayload inp auth)) :
      Step env s inp auth
        { op := op', lineage := s.lineage ++ [e], mode := .RUN }
        (.committed e)

  | refuse {s inp auth e}
      (hMode     : s.mode = .RUN)
      (hNoBreach : env.isRootBreach s inp auth = false)
      (hDeny     : env.admits s inp auth = false)
      (hE        : e = mkSealedEvent env .refusal (headDigest s.lineage)
                         (env.hashOp s.op) (env.mkPayload inp auth)) :
      Step env s inp auth
        { op := s.op, lineage := s.lineage ++ [e], mode := .RUN }
        (.rejected e)

  | haltOnBreach {s inp auth e}
      (hMode   : s.mode = .RUN)
      (hBreach : env.isRootBreach s inp auth = true)
      (hE      : e = mkSealedEvent env .haltBreach (headDigest s.lineage)
                       (env.hashOp s.op) (env.mkPayload inp auth)) :
      Step env s inp auth
        { op := s.op, lineage := s.lineage ++ [e], mode := .HALT }
        (.halted e)

  | haltReject {s inp auth e}
      (hMode  : s.mode = .HALT)
      (hNoRec : env.authRecovery s inp auth = false)
      (hE     : e = mkSealedEvent env .refusal (headDigest s.lineage)
                      (env.hashOp s.op) (env.mkPayload inp auth)) :
      Step env s inp auth
        { op := s.op, lineage := s.lineage ++ [e], mode := .HALT }
        (.halted e)

  | recover {s inp auth e}
      (hMode : s.mode = .HALT)
      (hRec  : env.authRecovery s inp auth = true)
      (hE    : e = mkSealedEvent env .recovery (headDigest s.lineage)
                     (env.hashOp s.op) (env.mkPayload inp auth)) :
      Step env s inp auth
        { op := s.op, lineage := s.lineage ++ [e], mode := .RUN }
        (.recovered e)

  /-- Pre-commit crash prior to durable append (abstract boundary; physical fsync is refined externally). -/
  | crashPreCommit {s inp auth} :
      Step env s inp auth s .crashedUncommitted

/-- Parameterized reachability keeps `s₁` fixed during induction. -/
inductive Reachable {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (s₁ : State Op Digest Payload) :
    State Op Digest Payload → Prop where
  | refl : Reachable env s₁ s₁
  | step {s₂ s₃ inp auth out} :
      Reachable env s₁ s₂ →
      Step env s₂ inp auth s₃ out →
      Reachable env s₁ s₃

inductive ReachableNoRecovery {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (s₁ : State Op Digest Payload) :
    State Op Digest Payload → Prop where
  | refl : ReachableNoRecovery env s₁ s₁
  | step {s₂ s₃ inp auth out} :
      ReachableNoRecovery env s₁ s₂ →
      Step env s₂ inp auth s₃ out →
      env.authRecovery s₂ inp auth = false →
      ReachableNoRecovery env s₁ s₃

/-! ## Core Invariant Theorems -/

section Theorems

variable {Op Input Digest Payload Auth : Type u}
variable {env : Env Op Input Digest Payload Auth}
variable {s s' s₀ s₁ s₂ : State Op Digest Payload}
variable {inp : Input} {auth : Auth} {out : Output Digest Payload}

/-- Invariant 1a: Prefix preservation on every transition (Γ_n ≼ Γ_{n+1}). -/
theorem step_historical_immutability
    (h : Step env s inp auth s' out) :
    s.lineage ≼ s'.lineage := by
  cases h with
  | commit _ _ _ _ _ => exact isPrefix_append_singleton _ _
  | refuse _ _ _ _ => exact isPrefix_append_singleton _ _
  | haltOnBreach _ _ _ => exact isPrefix_append_singleton _ _
  | haltReject _ _ _ => exact isPrefix_append_singleton _ _
  | recover _ _ _ => exact isPrefix_append_singleton _ _
  | crashPreCommit => exact isPrefix_refl _

/-- Invariant 1b: Prefix preservation across multi-step executions. -/
theorem reachable_historical_immutability
    (h : Reachable env s₁ s₂) :
    s₁.lineage ≼ s₂.lineage := by
  induction h with
  | refl => exact isPrefix_refl _
  | step _ hStep ih => exact isPrefix_trans ih (step_historical_immutability hStep)

/-- Invariant 2: Retained Genesis anchor is externally valid, not merely initial. -/
theorem genesis_valid_and_preserved
    {g : Event Digest Payload}
    (hInit : ValidInitial env s₀ g)
    (hReach : Reachable env s₀ s) :
    [g] ≼ s.lineage ∧ ValidGenesis env g := by
  rcases hInit with ⟨hγ, _, hGen⟩
  refine ⟨?_, hGen⟩
  rw [← hγ]
  exact reachable_historical_immutability hReach

/-- Invariant 3: Operational advancement requires a sealed commit bound to prevHead and postOpHash. -/
theorem step_operational_accountability
    (h : Step env s inp auth s' out)
    (hDelta : s'.op ≠ s.op) :
    ∃ e, s'.lineage = s.lineage ++ [e] ∧
         Committed (headDigest s.lineage) (env.hashOp s'.op) e ∧
         e.kind = .commit ∧
         s.mode = .RUN ∧
         env.isRootBreach s inp auth = false ∧
         env.admits s inp auth = true := by
  cases h with
  | commit hMode hNoBreach hAdmit _ hE =>
      subst hE
      exact ⟨_, rfl, ⟨rfl, rfl⟩, rfl, hMode, hNoBreach, hAdmit⟩
  | refuse _ _ _ _ => exact absurd rfl hDelta
  | haltOnBreach _ _ _ => exact absurd rfl hDelta
  | haltReject _ _ _ => exact absurd rfl hDelta
  | recover _ _ _ => exact absurd rfl hDelta
  | crashPreCommit => exact absurd rfl hDelta

/-- Invariant 4a: Single-step preservation of chained lineage validity & replay agreement. -/
theorem step_preserves_validLineage
    (h : Step env s inp auth s' out)
    (hVL : ValidLineage env s.lineage s.op) :
    ValidLineage env s'.lineage s'.op := by
  rcases hVL with ⟨g, es, hγ, hGen, hChain⟩
  cases h with
  | commit _ _ _ hOp hE =>
      subst hOp; subst hE
      let e := mkSealedEvent env .commit (headDigest (g :: es))
                 (env.hashOp (env.applyOp s.op inp)) (env.mkPayload inp auth)
      refine ⟨g, es ++ [e], by simp [hγ, e], hGen, ?_⟩
      exact hChain.snoc_eq
        (by simp [e, replayStep, mkSealedEvent, env.extract_mk])
        (by simp [e, mkSealedEvent, headDigest_cons_eq_chainHead])
        rfl
        rfl
  | refuse _ _ _ hE =>
      subst hE
      let e := mkSealedEvent env .refusal (headDigest (g :: es))
                 (env.hashOp s.op) (env.mkPayload inp auth)
      refine ⟨g, es ++ [e], by simp [hγ, e], hGen, ?_⟩
      exact hChain.snoc_eq
        rfl
        (by simp [e, mkSealedEvent, headDigest_cons_eq_chainHead])
        rfl
        rfl
  | haltOnBreach _ _ hE =>
      subst hE
      let e := mkSealedEvent env .haltBreach (headDigest (g :: es))
                 (env.hashOp s.op) (env.mkPayload inp auth)
      refine ⟨g, es ++ [e], by simp [hγ, e], hGen, ?_⟩
      exact hChain.snoc_eq
        rfl
        (by simp [e, mkSealedEvent, headDigest_cons_eq_chainHead])
        rfl
        rfl
  | haltReject _ _ hE =>
      subst hE
      let e := mkSealedEvent env .refusal (headDigest (g :: es))
                 (env.hashOp s.op) (env.mkPayload inp auth)
      refine ⟨g, es ++ [e], by simp [hγ, e], hGen, ?_⟩
      exact hChain.snoc_eq
        rfl
        (by simp [e, mkSealedEvent, headDigest_cons_eq_chainHead])
        rfl
        rfl
  | recover _ _ hE =>
      subst hE
      let e := mkSealedEvent env .recovery (headDigest (g :: es))
                 (env.hashOp s.op) (env.mkPayload inp auth)
      refine ⟨g, es ++ [e], by simp [hγ, e], hGen, ?_⟩
      exact hChain.snoc_eq
        rfl
        (by simp [e, mkSealedEvent, headDigest_cons_eq_chainHead])
        rfl
        rfl
  | crashPreCommit =>
      exact ⟨g, es, hγ, hGen, hChain⟩

/-- Invariant 4b: Multi-step preservation of chained lineage validity. -/
theorem reachable_validLineage
    {g : Event Digest Payload}
    (hInit : ValidInitial env s₀ g)
    (hReach : Reachable env s₀ s) :
    ValidLineage env s.lineage s.op := by
  induction hReach with
  | refl => exact validInitial_implies_validLineage hInit
  | step _ hStep ih => exact step_preserves_validLineage hStep ih

/-- State-to-lineage consistency theorem: O_n = ReplayProjection(Γ_n) for all reachable states. -/
theorem reachable_replay_consistency
    {g : Event Digest Payload}
    (hInit : ValidInitial env s₀ g)
    (hReach : Reachable env s₀ s) :
    replayFromGenesis env s.lineage = some s.op :=
  validLineage_implies_replay (reachable_validLineage hInit hReach)

/-- Invariant 5a: Abstract refusal integrity (physical durability across crashes is a runtime obligation). -/
theorem step_refusal_integrity
    (h : Step env s inp auth s' out)
    (hRej : isRejectionOutput out) :
    s'.op = s.op ∧
    s.lineage ≺ s'.lineage ∧
    ∃ e, (out = .rejected e ∨ out = .halted e) ∧
         s'.lineage = s.lineage ++ [e] ∧
         s'.lineage.getLast? = some e ∧
         Committed (headDigest s.lineage) (env.hashOp s.op) e := by
  cases h with
  | commit _ _ _ _ _ => cases hRej
  | refuse _ _ _ hE =>
      subst hE
      exact ⟨rfl, strictPrefix_append_singleton _ _, _, Or.inl rfl, rfl,
             getLast?_append_singleton _ _, ⟨rfl, rfl⟩⟩
  | haltOnBreach _ _ hE =>
      subst hE
      exact ⟨rfl, strictPrefix_append_singleton _ _, _, Or.inr rfl, rfl,
             getLast?_append_singleton _ _, ⟨rfl, rfl⟩⟩
  | haltReject _ _ hE =>
      subst hE
      exact ⟨rfl, strictPrefix_append_singleton _ _, _, Or.inr rfl, rfl,
             getLast?_append_singleton _ _, ⟨rfl, rfl⟩⟩
  | recover _ _ _ => cases hRej
  | crashPreCommit => cases hRej

/-- Invariant 5b: Pre-commit crash cannot emit a rejection verdict. -/
theorem rejection_implies_non_crash_tip
    (h : Step env s inp auth s' out)
    (hRej : isRejectionOutput out) :
    out ≠ .crashedUncommitted ∧ s.lineage.length < s'.lineage.length := by
  have ⟨_, hStrict, _⟩ := step_refusal_integrity h hRej
  refine ⟨?_, hStrict.2⟩
  intro hCrash
  rw [hCrash] at hRej
  cases hRej

/-- Invariant 6a: Single-step HALT absorption without authorized recovery. -/
theorem step_halt_absorption
    (h : Step env s inp auth s' out)
    (hHalt : s.mode = .HALT)
    (hNoRec : env.authRecovery s inp auth = false) :
    s'.mode = .HALT ∧ s'.op = s.op := by
  cases h with
  | commit hRun _ _ _ _ => rw [hHalt] at hRun; cases hRun
  | refuse hRun _ _ _ => rw [hHalt] at hRun; cases hRun
  | haltOnBreach hRun _ _ => rw [hHalt] at hRun; cases hRun
  | haltReject _ _ _ => exact ⟨rfl, rfl⟩
  | recover _ hRec _ => rw [hNoRec] at hRec; cases hRec
  | crashPreCommit => exact ⟨hHalt, rfl⟩

/-- Even authorized recovery leaves operational state O untouched. -/
theorem step_halted_no_op_change
    (h : Step env s inp auth s' out)
    (hHalt : s.mode = .HALT) :
    s'.op = s.op := by
  cases h with
  | commit hRun _ _ _ _ => rw [hHalt] at hRun; cases hRun
  | refuse _ _ _ _ => rfl
  | haltOnBreach _ _ _ => rfl
  | haltReject _ _ _ => rfl
  | recover _ _ _ => rfl
  | crashPreCommit => rfl

/-- Invariant 6b: Multi-step HALT absorption (fixed `s₁` parameter ensures clean IH). -/
theorem reachable_halt_absorption
    (h : ReachableNoRecovery env s₁ s₂)
    (hHalt : s₁.mode = .HALT) :
    s₂.mode = .HALT ∧ s₂.op = s₁.op := by
  induction h with
  | refl => exact ⟨hHalt, rfl⟩
  | step _ hStep hNoRec ih =>
      have ⟨hHalt₂, hOp₂⟩ := ih
      have ⟨hHalt₃, hOp₃⟩ := step_halt_absorption hStep hHalt₂ hNoRec
      exact ⟨hHalt₃, hOp₃.trans hOp₂⟩

/-- Central Theorem: π_O is non-injective over reachable states.
    Note: the witness exhibits prefix-consistent `DistinctHistories` (s₀.lineage ≺ s₂.lineage),
    NOT `Equivocation`. -/
theorem endpoint_projection_non_injective
    (hMode : s₀.mode = .RUN)
    (hNoBreach : env.isRootBreach s₀ inp auth = false)
    (hDeny : env.admits s₀ inp auth = false) :
    ∃ s₁ s₂ : State Op Digest Payload,
      Reachable env s₀ s₁ ∧
      Reachable env s₀ s₂ ∧
      piO s₁ = piO s₂ ∧
      DistinctHistories s₁.lineage s₂.lineage ∧
      s₁.lineage ≺ s₂.lineage ∧
      s₁ ≠ s₂ := by
  let e := mkSealedEvent env .refusal (headDigest s₀.lineage)
             (env.hashOp s₀.op) (env.mkPayload inp auth)
  let s₂ : State Op Digest Payload :=
    { op := s₀.op, lineage := s₀.lineage ++ [e], mode := .RUN }
  have hStep : Step env s₀ inp auth s₂ (.rejected e) :=
    Step.refuse hMode hNoBreach hDeny rfl
  have hStrict : s₀.lineage ≺ s₂.lineage := strictPrefix_append_singleton _ _
  have hDistinct : DistinctHistories s₀.lineage s₂.lineage := by
    intro hEq
    have hLen : s₀.lineage.length = s₂.lineage.length := congrArg List.length hEq
    exact Nat.ne_of_lt hStrict.2 hLen
  exact ⟨s₀, s₂, Reachable.refl,
         Reachable.step Reachable.refl hStep,
         rfl, hDistinct, hStrict,
         fun hEq => hDistinct (congrArg State.lineage hEq)⟩

end Theorems

end TrueAlphaSpiral.DNA
