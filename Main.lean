import SAM

open SAM

def fixtures : List (String × Report) :=
  [("skipped", skippedReport), ("clean", cleanReport),
   ("failed", failedReport), ("partial", partialReport),
   ("inconsistent", inconsistentReport), ("missingExit", missingExitReport),
   ("masked", maskedFailureReport)]

def stateName : MemoryState → String
  | .sealed => "SEALED"
  | .unresolved => "UNRESOLVED"
  | .hypothetical => "HYPOTHETICAL"
  | .asserted => "ASSERTED"
  | .verified => "VERIFIED"
  | .contradicted => "CONTRADICTED"
  | .superseded => "SUPERSEDED"
  | .revoked => "REVOKED"

def main (args : List String) : IO Unit := do
  if args == ["--fixtures"] then
    for (name, report) in fixtures do
      IO.println (name ++ ":" ++ String.intercalate "," ((states report).map stateName))
  else
    IO.println "SAM-1.0 Lean model (synthetic, session-only)"
    for (name, report) in fixtures do
      IO.println s!"{name}: {repr (states report)}"
    IO.println s!"reviewer after revoke: {repr demoFinal.reviewerAccess}"
    IO.println s!"authorized public projection: {repr demoFinal.publicD}"
    IO.println s!"journal events: {demoFinal.journal.length}"
    IO.println "Integrity receipt is abstract; run Python/browser for actual cryptography."
