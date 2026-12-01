import Lean

namespace SAM

/-- Protocol vocabulary. Permission and epistemic dimensions remain distinct. -/
inductive MemoryState where
  | sealed | unresolved | hypothetical | asserted | verified
  | contradicted | superseded | revoked
  deriving DecidableEq, BEq, Repr

def resolve (b : Bool) : MemoryState :=
  if b then .verified else .contradicted

structure Tally where
  expected : Nat
  passed : Nat
  failed : Nat
  skipped : Nat
  deriving DecidableEq, BEq, Repr

def Tally.consistent (t : Tally) : Bool :=
  t.expected == t.passed + t.failed + t.skipped

def Tally.allTwelve (t : Tally) : Bool :=
  t.expected == 12 && t.passed == 12

/-- none means absent evidence, never zero. Naturals exclude negative counts.
    Parsing and the JS safe-integer boundary are outside this model. -/
structure Report where
  expected : Option Nat := none
  passed : Option Nat := none
  failed : Option Nat := none
  skipped : Option Nat := none
  exitCode : Option Nat := none
  deriving DecidableEq, BEq, Repr

def Report.tally (r : Report) : Option Tally :=
  match r.expected, r.passed, r.failed, r.skipped with
  | some e, some p, some f, some s => some ⟨e, p, f, s⟩
  | _, _, _, _ => none

/-- H1: exactly twelve expected tests passed. -/
def h1 (r : Report) : MemoryState :=
  match r.tally with
  | none => .unresolved
  | some t => if t.consistent then resolve t.allTwelve else .unresolved

/-- H2: runner exited zero and at least one test was skipped. -/
def h2 (r : Report) : MemoryState :=
  match r.tally, r.exitCode with
  | some t, some e =>
    if t.consistent then resolve (e == 0 && decide (t.skipped > 0)) else .unresolved
  | _, _ => .unresolved

/-- H3: nonzero runner exit code, independent of tally validity. -/
def h3 (r : Report) : MemoryState :=
  match r.exitCode with
  | none => .unresolved
  | some e => resolve (e != 0)

/-- H4: complete count record is inconsistent. -/
def h4 (r : Report) : MemoryState :=
  match r.tally with
  | none => .unresolved
  | some t => resolve (!t.consistent)

structure Finding where
  report : Report
  H1 : MemoryState
  H2 : MemoryState
  H3 : MemoryState
  H4 : MemoryState
  deriving DecidableEq, BEq, Repr

def classify (r : Report) : Finding :=
  ⟨r, h1 r, h2 r, h3 r, h4 r⟩

theorem classify_preserves_evidence (r : Report) :
    (classify r).report = r := rfl

theorem missing_tally_h1 (r : Report) (h : r.tally = none) :
    h1 r = .unresolved := by simp [h1, h]

theorem missing_tally_h2 (r : Report) (h : r.tally = none) :
    h2 r = .unresolved := by simp [h2, h]

theorem missing_tally_h4 (r : Report) (h : r.tally = none) :
    h4 r = .unresolved := by simp [h4, h]

theorem inconsistent_tally (r : Report) (t : Tally)
    (h : r.tally = some t) (hc : t.consistent = false) :
    h1 r = .unresolved ∧ h2 r = .unresolved ∧ h4 r = .verified := by
  cases he : r.exitCode <;> simp [h1, h2, h4, h, hc, he, resolve]

theorem consistent_h1 (r : Report) (t : Tally)
    (h : r.tally = some t) (hc : t.consistent = true) :
    h1 r = resolve t.allTwelve := by simp [h1, h, hc]

theorem consistent_h4 (r : Report) (t : Tally)
    (h : r.tally = some t) (hc : t.consistent = true) :
    h4 r = .contradicted := by simp [h4, h, hc, resolve]

theorem exit_independent (r q : Report) (h : r.exitCode = q.exitCode) :
    h3 r = h3 q := by simp [h3, h]

theorem missing_exit_h3 (r : Report) (h : r.exitCode = none) :
    h3 r = .unresolved := by simp [h3, h]

theorem missing_exit_h2 (r : Report) (h : r.exitCode = none) :
    h2 r = .unresolved := by
  cases ht : r.tally <;> simp [h2, h, ht]

theorem resolve_verified (b : Bool) :
    resolve b = .verified ↔ b = true := by cases b <;> decide

theorem resolve_contradicted (b : Bool) :
    resolve b = .contradicted ↔ b = false := by cases b <;> decide

/-- A positive H1 resolution requires a witnessed consistent tally. -/
theorem h1_verified_sound (r : Report) (hv : h1 r = .verified) :
    ∃ t : Tally, r.tally = some t ∧ t.consistent = true ∧ t.allTwelve = true := by
  cases ht : r.tally with
  | none => simp [h1, ht] at hv
  | some t =>
    cases hc : t.consistent with
    | false => simp [h1, ht, hc] at hv
    | true =>
      have ha : resolve t.allTwelve = .verified := by simpa [h1, ht, hc] using hv
      exact ⟨t, by first | exact ht | rfl, hc, (resolve_verified _).mp ha⟩

/-- A negative H1 resolution also requires complete consistent evidence. -/
theorem h1_contradicted_sound (r : Report) (hv : h1 r = .contradicted) :
    ∃ t : Tally, r.tally = some t ∧ t.consistent = true ∧ t.allTwelve = false := by
  cases ht : r.tally with
  | none => simp [h1, ht] at hv
  | some t =>
    cases hc : t.consistent with
    | false => simp [h1, ht, hc] at hv
    | true =>
      have ha : resolve t.allTwelve = .contradicted := by simpa [h1, ht, hc] using hv
      exact ⟨t, by first | exact ht | rfl, hc, (resolve_contradicted _).mp ha⟩

/-- Shared fixtures, with report-scope semantics only. -/
def skippedReport : Report := ⟨some 12, some 11, some 0, some 1, some 0⟩
def cleanReport : Report := ⟨some 12, some 12, some 0, some 0, some 0⟩
def failedReport : Report := ⟨some 12, some 10, some 2, some 0, some 1⟩
def partialReport : Report := ⟨some 12, some 11, none, none, some 0⟩
def inconsistentReport : Report := ⟨some 12, some 11, some 0, some 0, some 0⟩
def missingExitReport : Report := ⟨some 12, some 12, some 0, some 0, none⟩
def maskedFailureReport : Report := ⟨some 12, some 10, some 2, some 0, some 0⟩

def states (r : Report) : List MemoryState := [h1 r, h2 r, h3 r, h4 r]

example : states skippedReport = [.contradicted, .verified, .contradicted, .contradicted] := by decide
example : states cleanReport = [.verified, .contradicted, .contradicted, .contradicted] := by decide
example : states failedReport = [.contradicted, .contradicted, .verified, .contradicted] := by decide
example : states partialReport = [.unresolved, .unresolved, .contradicted, .unresolved] := by decide
example : states inconsistentReport = [.unresolved, .unresolved, .contradicted, .verified] := by decide
example : states missingExitReport = [.verified, .unresolved, .unresolved, .contradicted] := by decide
example : states maskedFailureReport = [.contradicted, .contradicted, .contradicted, .contradicted] := by decide

end SAM
