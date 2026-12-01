# SAM-1.0 Lean formalization

## Status and scope

This is an executable formal model of the existing bounded SAM-COUNT-1 lab, not an independently certified implementation. Lean 4.28.0 is pinned; no Mathlib dependency is required. A source declaration is not a checked proof until Lean builds it. Consult the CI logs for actual status.

| Component | Lean model | Boundary |
|---|---|---|
| Memory states | MemoryState and independent Access types | No claims about consciousness, physical superposition or autonomous persistence |
| Evidence | Report, Tally, h1–h4, classify | Natural-number counts; missing fields are Option.none; no parsing or authenticity guarantee |
| A | Original and readA | Integrity receipt is a Boolean input, not AES-GCM verification |
| B | Commitment and readB | Opaque record ID and digest; no collision resistance claim |
| C | Event, journal, step, replay | Ordered event metadata; not a cryptographically anchored log |
| D | PublicProjection and readD | Structural allowlist; no claim about disclosure safety of arbitrary counts |
| Authorization | Role, Access, permitted, readA/readC | Simulated roles, not production identity or authentication |
| Correction | canCorrect, correction and immutable original | Exact example claim only, preserves checked report; no arbitrary proposition prover |
| Revocation | revoke_denies_future_reads, revoke_preserves_public | Cannot erase prior knowledge or downloaded copies |
| Benchmark | exact deletion masks, exitBaseline, Metrics | Consistent latent tally, unchanged observed fields; no forged evidence, distributional or real-world guarantee |
| Replay | Sound, step_sound, replay_sound | Reachable abstract states from initialize; not a refinement proof of Python or JavaScript |

The benchmark theorem states that H1 on a consistent tally under any exact deletion mask is either unresolved or agrees with the complete tally. It does not show that the original report is truthful.

The browser and Python remain the actual cryptographic implementations. Lean models the guard and receipt, not AES-256-GCM or SHA-256. The browser is not compiled from Lean; CI compares seven shared classifier fixtures across runtimes, which is a finite conformance check rather than a proof of equivalence.

## Reproduce

```bash
lake build
lake exe sam_demo
lake exe sam_demo --fixtures
lake env lean SAM/Audit.lean
```

See [GitHub Actions](https://github.com/enuminous/SAM/actions/workflows/lean.yml). CI runs the compiler, checks the axiom audit for admitted or compiler-trusted proof shortcuts, executes the demo, and compares the seven fixture classifications with Python and the embedded browser JavaScript. No claim of an independent audit is made.
