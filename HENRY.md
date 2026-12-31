# SAM-HENRY-001 — Henry Coordination Layer

**Henry framework author:** John Holder.  
**Status:** published reference implementation; deterministic local prototype.  
**Scope:** attention assignment, two-feeler routing, Sofia admission gate, labeled blackboard, source-grounded document bridge.  
**Non-claims:** no model execution, factual verification, persistent memory, production security, or consciousness inference.

## Design

SAM remains the epistemic memory and authorization substrate. Henry is an optional coordinator above it.

1. **Attention:** assignments are derived from supplied observed-activity events. The logic role follows the highest-weighted topic. The counterexample role is assigned a distinct, least-attended alternative when one is supplied. This is deterministic routing, not semantic understanding.
2. **Feelers:** external producers receive assignments and return structured proposals. They do not decide, write verified states, or execute actions through this module.
3. **Sofia:** validates exact schema, authorized role, registered assignment, allowed proposal kind, confidence range, and exact quoted source span. Passing Sofia means structurally admissible and source-grounded, not true.
4. **Blackboard:** stores admitted exhibits with the label `FEELER_PROPOSAL_NOT_VERIFIED`; entries expire after a configurable TTL.
5. **Document bridge:** segments text into source-offset claim candidates and extracts a normalized vocabulary. Claim candidates are labeled `ASSERTED_NOT_VERIFIED`.

## Interface

`Henry(source_documents, blackboard_ttl=3600)`  
`assign(events, alternatives=(), now=None)` returns logic and counterexample assignments.  
`receive(raw_proposal)` admits a proposal through Sofia and places it on the blackboard.  
`exhibits(now=None)` returns active, labeled exhibits.  
`DocumentBridge.build(document, source_id)` returns exact source spans and vocabulary.

A proposal must contain exactly: `assignment_id`, `feeler`, `kind`, `text`, `source_id`, `source_start`, `source_end`, `source_quote`, and `confidence`.

## Explicit boundaries

- No LLMs or feeler processes are launched. The implementation defines a contract for external producers.
- Attention events are inputs from a trusted caller; this prototype does not independently observe user behavior.
- Counterexample divergence is based on supplied topic labels and current event weights, not embeddings or semantic novelty.
- Sofia checks source-span fidelity and structural authorization, not logical validity or truth.
- The in-memory blackboard is not durable, tamper-evident, or access-controlled against direct Python object access.
- The module does not yet persist assignments, exhibits, or provenance into SAM Documents A–D.
- No Kalman filter, crawler, background daemon, or autonomous wake-dreamer is implemented. Those require separately specified and calibrated components.
- No state is promoted to `VERIFIED` by this layer. A separate SAM verification procedure must do that.
- The module is not a production security boundary.

## Tests

`test_henry.py` checks focus-following, divergent assignment, source-span admission, rejection of tampered quotes, assignment spoofing, invalid confidence, TTL expiry, and exact document-bridge spans. These are unit tests of the reference implementation, not an independent audit or a test of actual model performance.

## Next experiments

1. Connect two independently configured feeler providers without granting either write authority.
2. Measure error diversity and correlated failure across blinded tasks.
3. Benchmark attention collapse and counterexample yield against non-divergent routing.
4. Add SAM-backed persistent exhibit records with chained journal commitments and explicit retention/deletion semantics.
5. Calibrate any future noisy retrieval/filter layer before allowing it to influence attention.
