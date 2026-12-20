import TAS_DNA_Transition

namespace TrueAlphaSpiral.DNA.WitnessRefinement

open TrueAlphaSpiral.DNA

universe u

/-- Abstract CLI exit codes for `witness.py` (0 and 20–24), plus non-verdict crash/IO exit. -/
inductive WitnessExitCode where
  | code0
  | code20 | code21 | code22 | code23 | code24
  | crashOther
  deriving DecidableEq, Repr

/-- Exact per-code semantic classification to be bound to the `witness.py` CLI spec. -/
inductive VerdictClass where
  | commit
  | refusalOrHalt
  | uncommittedCrash
  deriving DecidableEq, Repr

structure ExitBinding (Digest Payload : Type u) where
  classify : WitnessExitCode → VerdictClass
  /-- Obligation 1: exit code 0 corresponds strictly to `.commit`. -/
  zero_is_commit : classify .code0 = .commit
  /-- Obligation 2: crash exit cannot classify as commit or refusal/halt. -/
  crash_is_uncommitted : classify .crashOther = .uncommittedCrash
  /-- Obligation 3: physical fsync witness predicate proving receipt durability before stdout/exit. -/
  durablyPersisted : List (Event Digest Payload) → Prop

def OutputMatchesVerdict {Digest Payload : Type u}
    (out : Output Digest Payload) : VerdictClass → Prop
  | .commit           => ∃ r, out = .committed r
  | .refusalOrHalt    => isRejectionOutput out
  | .uncommittedCrash => out = .crashedUncommitted

/-- Refinement obligation: every observed `witness.py` exit code obeys the `Step` contract
    and physically persisted the tip receipt before reporting refusal or commit. -/
def RuntimeRefinesStep {Op Input Digest Payload Auth : Type u}
    (env : Env Op Input Digest Payload Auth)
    (b : ExitBinding Digest Payload)
    (s s' : State Op Digest Payload)
    (inp : Input) (auth : Auth)
    (rc : WitnessExitCode) : Prop :=
  ∃ out,
    Step env s inp auth s' out ∧
    OutputMatchesVerdict out (b.classify rc) ∧
    (b.classify rc ≠ .uncommittedCrash → b.durablyPersisted s'.lineage)

/-- Any exit code classified as refusal/halt leaves O unchanged, strictly grows Γ,
    and requires durable tip persistence. -/
theorem refusal_exit_preserves_op_and_persists
    {Op Input Digest Payload Auth : Type u}
    {env : Env Op Input Digest Payload Auth}
    {b : ExitBinding Digest Payload}
    {s s' : State Op Digest Payload}
    {inp : Input} {auth : Auth} {rc : WitnessExitCode}
    (hRef : RuntimeRefinesStep env b s s' inp auth rc)
    (hCls : b.classify rc = .refusalOrHalt) :
    s'.op = s.op ∧ s.lineage ≺ s'.lineage ∧ b.durablyPersisted s'.lineage := by
  rcases hRef with ⟨out, hStep, hMatch, hPersist⟩
  rw [hCls] at hMatch hPersist
  rcases step_refusal_integrity hStep hMatch with ⟨hOp, hStrict, _⟩
  exact ⟨hOp, hStrict, hPersist (by intro h; cases h)⟩

end TrueAlphaSpiral.DNA.WitnessRefinement
