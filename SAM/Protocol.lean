import SAM.Evidence

namespace SAM

inductive Role where
  | principal | reviewer | observer
  deriving DecidableEq, BEq, Repr

inductive Access where
  | sealed | granted | revoked
  deriving DecidableEq, BEq, Repr

/-- Document A's abstract plaintext. No cryptographic primitive is modeled. -/
structure Original where
  assertion : String
  source : String
  report : Report
  deriving DecidableEq, BEq, Repr

/-- Document B: opaque externally produced commitment; no hash axiom. -/
structure Commitment where
  recordId : String
  digest : String
  deriving DecidableEq, BEq, Repr

/-- Document D: deliberately excludes assertion, source, digest secrets and keys. -/
structure PublicProjection where
  recordId : String
  finding : Finding
  deriving DecidableEq, BEq, Repr

/-- A Boolean integrity receipt models an external cryptographic check.
    This specification does not assert that AES-GCM or SHA-256 is sound. -/
inductive Action where
  | grant | revoke | verify (integrityAccepted : Bool) | correct | release
  deriving DecidableEq, BEq, Repr

structure Event where
  role : Role
  action : Action
  deriving DecidableEq, BEq, Repr

structure Session where
  original : Original
  commitment : Commitment
  reviewerAccess : Access := .sealed
  verification : Option Finding := none
  correction : Option Finding := none
  publicD : Option PublicProjection := none
  journal : List Event := []
  deriving DecidableEq, BEq, Repr

def initialize (a : Original) (b : Commitment) : Session :=
  { original := a, commitment := b }

def canRead (s : Session) : Role → Bool
  | .principal => true
  | .reviewer => s.reviewerAccess == .granted
  | .observer => false

def readA (s : Session) (r : Role) (integrityAccepted : Bool) : Option Original :=
  if canRead s r && integrityAccepted then some s.original else none

def readB (s : Session) : Commitment := s.commitment

def readC (s : Session) (r : Role) : Option (List Event) :=
  if canRead s r then some s.journal else none

def readD (s : Session) : Option PublicProjection := s.publicD

/-- Corrections are restricted to the exact Python/browser example claim. -/
def canCorrect (s : Session) : Bool :=
  s.original.assertion == "All twelve tests passed." &&
  s.correction.isNone &&
  (match s.verification with
   | some v => v.H1 == .contradicted
   | none => false)

def permitted (s : Session) (r : Role) : Action → Bool
  | .grant => r == .principal
  | .revoke => r == .principal && s.reviewerAccess == .granted
  | .verify accepted => canRead s r && accepted
  | .correct => r == .principal && canCorrect s
  | .release => r == .principal && s.verification.isSome

/-- Internal update; call step, which applies the authorization gate. -/
private def applyAuthorized (s : Session) : Action → Session
  | .grant => {s with reviewerAccess := .granted}
  | .revoke => {s with reviewerAccess := .revoked}
  | .verify _ => {s with verification := some (classify s.original.report)}
  | .correct => {s with correction := s.verification}
  | .release =>
    {s with publicD := s.verification.map (fun v => ⟨s.commitment.recordId, v⟩)}

def step (s : Session) (r : Role) (a : Action) : Session :=
  if permitted s r a then
    {applyAuthorized s a with journal := s.journal ++ [⟨r, a⟩]}
  else s

def replay (s : Session) : List Event → Session
  | [] => s
  | e :: es => replay (step s e.role e.action) es

theorem denied_is_noop (s : Session) (r : Role) (a : Action)
    (h : permitted s r a = false) : step s r a = s := by simp [step, h]

theorem observer_cannot_read_a (s : Session) (ok : Bool) :
    readA s .observer ok = none := by simp [readA, canRead]

theorem observer_cannot_read_c (s : Session) :
    readC s .observer = none := by simp [readC, canRead]

theorem failed_integrity_denies_read (s : Session) (r : Role) :
    readA s r false = none := by simp [readA]

theorem failed_integrity_denies_verify (s : Session) (r : Role) :
    step s r (.verify false) = s := by simp [step, permitted]

theorem sealed_reviewer_denied (s : Session) (ok : Bool)
    (h : s.reviewerAccess = .sealed) :
    readA s .reviewer ok = none := by simp [readA, canRead, h]

theorem revoked_reviewer_denied (s : Session) (ok : Bool)
    (h : s.reviewerAccess = .revoked) :
    readA s .reviewer ok = none ∧ readC s .reviewer = none := by
  simp [readA, readC, canRead, h]

theorem principal_read_if_accepted (s : Session) :
    readA s .principal true = some s.original := rfl

theorem reviewer_cannot_grant (s : Session) :
    step s .reviewer .grant = s := by simp [step, permitted]

theorem reviewer_cannot_revoke (s : Session) :
    step s .reviewer .revoke = s := by simp [step, permitted]

theorem reviewer_cannot_correct (s : Session) :
    step s .reviewer .correct = s := by simp [step, permitted]

theorem reviewer_cannot_release (s : Session) :
    step s .reviewer .release = s := by simp [step, permitted]

theorem observer_noop (s : Session) (a : Action) :
    step s .observer a = s := by
  cases a <;> simp [step, permitted, canRead]

theorem principal_grant (s : Session) :
    (step s .principal .grant).reviewerAccess = .granted := by
  simp [step, permitted, applyAuthorized]

theorem principal_revoke (s : Session) (h : s.reviewerAccess = .granted) :
    (step s .principal .revoke).reviewerAccess = .revoked := by
  simp [step, permitted, applyAuthorized, h]

theorem revoke_denies_future_reads (s : Session) (ok : Bool)
    (h : s.reviewerAccess = .granted) :
    readA (step s .principal .revoke) .reviewer ok = none ∧
    readC (step s .principal .revoke) .reviewer = none :=
  revoked_reviewer_denied _ _ (principal_revoke s h)

theorem original_immutable (s : Session) (r : Role) (a : Action) :
    (step s r a).original = s.original := by
  unfold step
  split
  · cases a <;> rfl
  · rfl

theorem commitment_immutable (s : Session) (r : Role) (a : Action) :
    (step s r a).commitment = s.commitment := by
  unfold step
  split
  · cases a <;> rfl
  · rfl

theorem journal_append_only (s : Session) (r : Role) (a : Action) :
    ∃ suffix : List Event, (step s r a).journal = s.journal ++ suffix := by
  unfold step
  split
  · exact ⟨[⟨r, a⟩], rfl⟩
  · exact ⟨[], by simp⟩

theorem authorized_verify_exact (s : Session) (r : Role)
    (h : canRead s r = true) :
    (step s r (.verify true)).verification = some (classify s.original.report) := by
  simp [step, permitted, applyAuthorized, h]

theorem release_requires_verification (s : Session) (h : s.verification = none) :
    step s .principal .release = s := by simp [step, permitted, h]

theorem release_exact (s : Session) (v : Finding) (h : s.verification = some v) :
    readD (step s .principal .release) = some ⟨s.commitment.recordId, v⟩ := by
  simp [readD, step, permitted, applyAuthorized, h]

theorem no_public_change_except_release (s : Session) (r : Role) (a : Action)
    (h : a ≠ .release) : readD (step s r a) = readD s := by
  unfold readD step
  split
  · cases a with
    | grant => rfl
    | revoke => rfl
    | verify ok => rfl
    | correct => rfl
    | release => exact False.elim (h rfl)
  · rfl

theorem revoke_preserves_public (s : Session) :
    readD (step s .principal .revoke) = readD s :=
  no_public_change_except_release s .principal .revoke (by decide)

theorem revoke_preserves_verification (s : Session) :
    (step s .principal .revoke).verification = s.verification := by
  unfold step
  split <;> rfl

theorem correction_requires_verification (s : Session) (h : s.verification = none) :
    step s .principal .correct = s := by
  simp [step, permitted, canCorrect, h]

theorem duplicate_correction_denied (s : Session) (v : Finding)
    (h : s.correction = some v) : step s .principal .correct = s := by
  simp [step, permitted, canCorrect, h]

theorem authorized_correction (s : Session) (h : canCorrect s = true) :
    (step s .principal .correct).correction = s.verification ∧
    (step s .principal .correct).original = s.original := by
  constructor
  · simp [step, permitted, applyAuthorized, h]
  · exact original_immutable _ _ _

theorem replay_original_immutable (s : Session) (es : List Event) :
    (replay s es).original = s.original := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih =>
    simp only [replay, ih, original_immutable]

theorem replay_commitment_immutable (s : Session) (es : List Event) :
    (replay s es).commitment = s.commitment := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih =>
    simp only [replay, ih, commitment_immutable]

theorem replay_journal_append_only (s : Session) (es : List Event) :
    ∃ suffix : List Event, (replay s es).journal = s.journal ++ suffix := by
  induction es generalizing s with
  | nil => exact ⟨[], by simp [replay]⟩
  | cons e es ih =>
    obtain ⟨a, ha⟩ := journal_append_only s e.role e.action
    obtain ⟨b, hb⟩ := ih (step s e.role e.action)
    refine ⟨a ++ b, ?_⟩
    simp only [replay, hb, ha, List.append_assoc]

/-- Reachability invariant, not a claim about arbitrarily manufactured Session values. -/
def Sound (s : Session) : Prop :=
  (∀ v, s.verification = some v → v = classify s.original.report) ∧
  (∀ v, s.correction = some v → v = classify s.original.report) ∧
  (∀ d, s.publicD = some d → d = ⟨s.commitment.recordId, classify s.original.report⟩)

theorem initialized_sound (a : Original) (b : Commitment) : Sound (initialize a b) := by
  simp [Sound, initialize]

theorem step_sound (s : Session) (r : Role) (a : Action) (hs : Sound s) :
    Sound (step s r a) := by
  unfold step
  split
  · rcases hs with ⟨hv, hc, hd⟩
    cases a with
    | grant => exact ⟨hv, hc, hd⟩
    | revoke => exact ⟨hv, hc, hd⟩
    | verify ok =>
      refine ⟨?_, hc, hd⟩
      intro v h
      exact (Option.some.inj h).symm
    | correct => exact ⟨hv, hv, hd⟩
    | release =>
      refine ⟨hv, hc, ?_⟩
      intro d h
      cases he : s.verification with
      | none => simp [applyAuthorized, he] at h
      | some v =>
        have h' : some (⟨s.commitment.recordId, v⟩ : PublicProjection) = some d := by
          simpa [applyAuthorized, he] using h
        have hd' : (⟨s.commitment.recordId, v⟩ : PublicProjection) = d := Option.some.inj h'
        change d = (⟨s.commitment.recordId, classify s.original.report⟩ : PublicProjection)
        rw [← hd', hv v he]
  · exact hs

theorem replay_sound (s : Session) (es : List Event) (hs : Sound s) :
    Sound (replay s es) := by
  induction es generalizing s with
  | nil => exact hs
  | cons e es ih => exact ih _ (step_sound _ _ _ hs)

def demoOriginal : Original := ⟨"All twelve tests passed.", "Synthetic runner", skippedReport⟩
def demoCommitment : Commitment := ⟨"synthetic-id", "opaque-example-not-a-computed-hash"⟩
def demoSession : Session := initialize demoOriginal demoCommitment
def demoEvents : List Event :=
  [⟨.principal, .grant⟩, ⟨.reviewer, .verify true⟩,
   ⟨.principal, .correct⟩, ⟨.principal, .release⟩, ⟨.principal, .revoke⟩]
def demoFinal : Session := replay demoSession demoEvents

example : demoFinal.reviewerAccess = .revoked := by decide
example : demoFinal.correction = some (classify skippedReport) := by decide
example : demoFinal.publicD = some ⟨demoCommitment.recordId, classify skippedReport⟩ := by decide
example : readA demoFinal .reviewer true = none := by decide
example : readC demoFinal .reviewer = none := by decide
example : demoFinal.journal.length = 5 := by decide
example : Sound demoFinal := replay_sound _ _ (initialized_sound _ _)

end SAM
