import TAS_DNA_Transition

namespace TrueAlphaSpiral.DNA.Concrete

open TrueAlphaSpiral.DNA

def kindTag : EventKind → Nat
  | .genesis    => 0
  | .commit     => 1
  | .refusal    => 2
  | .haltBreach => 3
  | .recovery   => 4

/-- Non-cryptographic deterministic seal stub for Milestone 2 executable checks only. -/
def concreteSeal (kind : EventKind) (prev : Option Nat) (opHash : Nat)
    (payload : Nat × Bool) : Nat :=
  let p := match prev with | none => 0 | some d => d + 1
  let a := if payload.2 then 1 else 0
  kindTag kind * 1000003 + p * 1009 + opHash * 31 + payload.1 * 7 + a

def concreteEnv : Env Nat Nat Nat (Nat × Bool) Bool where
  hashOp       := id
  sealEvent    := concreteSeal
  admits       := fun _ inp auth => auth && decide (inp > 0) && decide (inp < 100)
  isRootBreach := fun _ inp _    => decide (inp ≥ 100)
  authRecovery := fun _ inp auth => auth && decide (inp = 0)
  applyOp      := fun op inp     => op + inp
  mkPayload    := fun inp auth   => (inp, auth)
  extractInput := Prod.fst
  extract_mk   := fun _ _        => rfl
  genesisOp    := fun _          => 0
  genesisValid := fun g          =>
    match g.kind, g.prevHead with
    | .genesis, none => g.payload.2 && decide (g.payload.1 = 0)
    | _, _           => false

def g0 : Event Nat (Nat × Bool) :=
  mkSealedEvent concreteEnv .genesis none 0 (0, true)

def s0 : State Nat Nat (Nat × Bool) :=
  { op := 0, lineage := [g0], mode := .RUN }

theorem s0_validInitial : ValidInitial concreteEnv s0 g0 :=
  ⟨rfl, rfl, rfl, rfl, by decide, rfl, rfl⟩

/-! ## Concrete 4-Step Trace: Commit → Refusal → Breach Halt → Halted Rejection -/

def e1 : Event Nat (Nat × Bool) :=
  mkSealedEvent concreteEnv .commit (headDigest s0.lineage) (concreteEnv.hashOp 5) (5, true)
def s1 : State Nat Nat (Nat × Bool) :=
  { op := 5, lineage := s0.lineage ++ [e1], mode := .RUN }

def e2 : Event Nat (Nat × Bool) :=
  mkSealedEvent concreteEnv .refusal (headDigest s1.lineage) (concreteEnv.hashOp 5) (5, false)
def s2 : State Nat Nat (Nat × Bool) :=
  { op := 5, lineage := s1.lineage ++ [e2], mode := .RUN }

def e3 : Event Nat (Nat × Bool) :=
  mkSealedEvent concreteEnv .haltBreach (headDigest s2.lineage) (concreteEnv.hashOp 5) (100, true)
def s3 : State Nat Nat (Nat × Bool) :=
  { op := 5, lineage := s2.lineage ++ [e3], mode := .HALT }

def e4 : Event Nat (Nat × Bool) :=
  mkSealedEvent concreteEnv .refusal (headDigest s3.lineage) (concreteEnv.hashOp 5) (5, true)
def s4 : State Nat Nat (Nat × Bool) :=
  { op := 5, lineage := s3.lineage ++ [e4], mode := .HALT }

theorem s1_step : Step concreteEnv s0 5 true s1 (.committed e1) :=
  Step.commit rfl (by decide) (by decide) rfl rfl

theorem s2_step : Step concreteEnv s1 5 false s2 (.rejected e2) :=
  Step.refuse rfl (by decide) (by decide) rfl

theorem s3_step : Step concreteEnv s2 100 true s3 (.halted e3) :=
  Step.haltOnBreach rfl (by decide) rfl

theorem s4_step : Step concreteEnv s3 5 true s4 (.halted e4) :=
  Step.haltReject rfl (by decide) rfl

theorem s4_reachable : Reachable concreteEnv s0 s4 :=
  Reachable.step
    (Reachable.step
      (Reachable.step
        (Reachable.step Reachable.refl s1_step)
        s2_step)
      s3_step)
    s4_step

/-- Identical operational endpoint (`op = 5`) with strictly extended, distinct history. -/
theorem trace_same_op_distinct_history :
    piO s1 = piO s2 ∧ DistinctHistories s1.lineage s2.lineage ∧ s1.lineage ≺ s2.lineage := by
  have hStrict : s1.lineage ≺ s2.lineage := strictPrefix_append_singleton s1.lineage e2
  refine ⟨rfl, ?_, hStrict⟩
  intro hEq
  exact Nat.ne_of_lt hStrict.2 (congrArg List.length hEq)

/-- Full replay reconstruction recovers `5` from `s4.lineage` alone. -/
theorem trace_replays_to_5 :
    replayFromGenesis concreteEnv s4.lineage = some 5 :=
  reachable_replay_consistency s0_validInitial s4_reachable

/-- Post-breach input without recovery remains HALTED with unchanged operational state. -/
theorem trace_halt_absorbed :
    s4.mode = .HALT ∧ s4.op = 5 :=
  step_halt_absorption s4_step rfl (by decide)

end TrueAlphaSpiral.DNA.Concrete
