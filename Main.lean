import SAM

open SAM

def main : IO Unit := do
  IO.println "SAM-1.0 Lean model (synthetic, session-only)"
  for (name, report) in [
      ("skipped", skippedReport), ("clean", cleanReport),
      ("failed", failedReport), ("partial", partialReport),
      ("inconsistent", inconsistentReport), ("missing exit", missingExitReport),
      ("masked failure", maskedFailureReport)] do
    IO.println s!"{name}: {repr (states report)}"
  IO.println s!"reviewer after revoke: {repr demoFinal.reviewerAccess}"
  IO.println s!"authorized public projection: {repr demoFinal.publicD}"
  IO.println s!"journal events: {demoFinal.journal.length}"
  IO.println "Integrity receipt is abstract; run Python/browser for actual cryptography."
