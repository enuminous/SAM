import SAM.Evidence

namespace SAM

/-- Exact deletion mask. Surviving evidence is unmodified. -/
structure Mask where
  expected : Bool
  passed : Bool
  failed : Bool
  skipped : Bool
  exitCode : Bool
  deriving DecidableEq, BEq, Repr

def maskReport (t : Tally) (e : Nat) (m : Mask) : Report :=
  ⟨if m.expected then some t.expected else none,
   if m.passed then some t.passed else none,
   if m.failed then some t.failed else none,
   if m.skipped then some t.skipped else none,
   if m.exitCode then some e else none⟩

/-- Masking cannot fabricate another complete tally. -/
theorem masked_tally_exact (t : Tally) (e : Nat) (m : Mask) :
    (maskReport t e m).tally = none ∨
    (maskReport t e m).tally = some t := by
  cases t with
  | mk te tp tf ts =>
    cases m with
    | mk a b c d ex =>
      cases a <;> cases b <;> cases c <;> cases d <;>
        simp [maskReport, Report.tally]

/-- The benchmark's central invariant: for any consistent latent tally
    and any exact deletion mask, H1 either abstains or agrees with truth.
    This does not cover forged fields, inaccurate reports, or external truth. -/
theorem masking_abstains_or_correct (t : Tally) (e : Nat) (m : Mask)
    (hc : t.consistent = true) :
    h1 (maskReport t e m) = .unresolved ∨
    h1 (maskReport t e m) = resolve t.allTwelve := by
  rcases masked_tally_exact t e m with h | h
  · exact Or.inl (missing_tally_h1 _ h)
  · exact Or.inr (consistent_h1 _ _ h hc)

theorem masking_no_false_positive (t : Tally) (e : Nat) (m : Mask)
    (hc : t.consistent = true)
    (hv : h1 (maskReport t e m) = .verified) :
    t.allTwelve = true := by
  rcases masking_abstains_or_correct t e m hc with h | h
  · rw [h] at hv
    contradiction
  · rw [h] at hv
    exact (resolve_verified _).mp hv

theorem masking_no_false_negative (t : Tally) (e : Nat) (m : Mask)
    (hc : t.consistent = true)
    (hv : h1 (maskReport t e m) = .contradicted) :
    t.allTwelve = false := by
  rcases masking_abstains_or_correct t e m hc with h | h
  · rw [h] at hv
    contradiction
  · rw [h] at hv
    exact (resolve_contradicted _).mp hv

def exitBaseline (r : Report) : MemoryState :=
  match r.exitCode with
  | none => .unresolved
  | some e => resolve (e == 0)

/-- Concrete counterexamples to treating exit code as full test passage. -/
theorem baseline_skipped_false_positive :
    exitBaseline skippedReport = .verified ∧ h1 skippedReport = .contradicted := by decide

theorem baseline_masked_failure_false_positive :
    exitBaseline maskedFailureReport = .verified ∧ h1 maskedFailureReport = .contradicted := by decide

theorem baseline_exit_only_overclaim :
    exitBaseline partialReport = .verified ∧ h1 partialReport = .unresolved := by decide

/-- Count each decision once; abstention is neither correct nor incorrect. -/
inductive Outcome where
  | correct | incorrect | abstain
  deriving DecidableEq, BEq, Repr

def outcome (truth : Bool) (decision : MemoryState) : Outcome :=
  match decision with
  | .verified => if truth then .correct else .incorrect
  | .contradicted => if truth then .incorrect else .correct
  | _ => .abstain

theorem resolve_is_correct (b : Bool) : outcome b (resolve b) = .correct := by
  cases b <;> decide

theorem masked_no_incorrect_outcome (t : Tally) (e : Nat) (m : Mask)
    (hc : t.consistent = true) :
    outcome t.allTwelve (h1 (maskReport t e m)) ≠ .incorrect := by
  rcases masking_abstains_or_correct t e m hc with h | h
  · simp [h, outcome]
  · rw [h, resolve_is_correct]
    decide

structure Metrics where
  correct : Nat := 0
  incorrect : Nat := 0
  abstain : Nat := 0
  deriving DecidableEq, BEq, Repr

def Metrics.total (m : Metrics) : Nat := m.correct + m.incorrect + m.abstain

def Metrics.add (m : Metrics) : Outcome → Metrics
  | .correct => {m with correct := m.correct + 1}
  | .incorrect => {m with incorrect := m.incorrect + 1}
  | .abstain => {m with abstain := m.abstain + 1}

theorem metrics_add_total (m : Metrics) (o : Outcome) :
    (m.add o).total = m.total + 1 := by
  cases o <;> simp [Metrics.add, Metrics.total, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]

def aggregate : List Outcome → Metrics
  | [] => {}
  | o :: os => (aggregate os).add o

theorem aggregate_total (os : List Outcome) :
    (aggregate os).total = os.length := by
  induction os with
  | nil => rfl
  | cons o os ih => simp [aggregate, metrics_add_total, ih]

theorem aggregate_no_incorrect (os : List Outcome)
    (h : ∀ o, o ∈ os → o ≠ .incorrect) :
    (aggregate os).incorrect = 0 := by
  induction os with
  | nil => rfl
  | cons o os ih =>
    have ho := h o (by simp)
    have hr : ∀ v, v ∈ os → v ≠ .incorrect := by
      intro v hv
      exact h v (by simp [hv])
    have hi := ih hr
    cases o with
    | correct => simpa [aggregate, Metrics.add] using hi
    | incorrect => exact False.elim (ho rfl)
    | abstain => simpa [aggregate, Metrics.add] using hi

end SAM
