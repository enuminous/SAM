# Superpositional Axiomatic Memory (SAM-1.0)

**Origin:** Monolithic LLC / EFMW\
**Status:** executable session-only reference prototype; synthetic demonstration only.\
**Package date:** 2026-12-01 (conversation date).

SAM separates claims, hypotheses, verification, provenance and authorization. It preserves unresolved alternatives without inventing certainty, and appends corrections rather than rewriting historical claims.

## Henry coordination layer (SAM-HENRY-001)

**Henry framework author:** John Holder.

The optional `henry.py` module adds a deterministic coordination layer inspired by Henry's proposed architecture: observed-activity attention assignment, asymmetric logic/counterexample routing, source-grounded proposal admission through Sofia, a labeled blackboard with expiry, and a document claim/vocabulary bridge. It is provider-agnostic: feeler models are external, untrusted producers and are not executed by this module. Gate admission validates schema, assignment authority and exact source spans; it does **not** verify truth or authorize a proposition's promotion to VERIFIED. The module is a local reference prototype, not a security boundary or persistent service.

Run its tests with `python -m unittest -v test_henry.py`. See [HENRY.md](HENRY.md) for scope, contracts, limitations and the proposed next experiments.

## Post-quantum master-reference experiment

[EFMW-SAM-PQ-002 — Corrigible Master-Reference Cryptography](experiments/EFMW-SAM-PQ-002/REPORT.md) is an independent exploratory protocol composition inspired by A. Beth Jones's TGS:ATE / ORION master-reference and adaptive constitutional principles. It uses real ML-DSA and SLH-DSA signatures; 28 expected-outcome checks passed, including two explicit security-boundary counterexamples. Exhaustive enumeration checked 8,192 policy configurations. An accurate master prevents modeled unsafe authorization, but the equivalent conventional control agrees in every case and an incorrect master remains a failure boundary. The original SAM-1.0 implementation and normative protocol are unchanged.

## Evidence-conditioned authorization and selective disclosure

[EFMW-SAM-PQ-002B — Immutable hypothesis commitments with dynamic evidence-based authorization](experiments/EFMW-SAM-PQ-002B/REPORT.md) tests the extension proposed by Lux “Freya” Stone and Asa Rah. A public verifier accepted all four correctly scoped replication grants and rejected all twelve signed grants backed by evidence for another slot. The public agenda identified the hidden scenario in a two-world disclosure test. The report includes the policy proof, signed replay fixture and limits of the privacy result.

## Post-quantum remediation

[ SAM-PQC-REMEDIATION-001 — Post-Quantum Cryptography Migration and Assurance ](PQC-REMEDIATION-001.md) records the 2026-12-30 USG follow-up priorities, SAM-specific cryptographic inventory, migration workflow, evidence requirements and non-claims. The core prototype currently uses AES-256-GCM and SHA-256 and has no public-key operation in `sam.py`; this source-level observation is not a deployment inventory or PQC certification. The existing EFMW-SAM-PQ-002 ML-DSA/SLH-DSA experiment is exploratory, not a production migration.

## Run locally

Python 3.10+ is intended; the supplied execution was performed on Python 3.13.5 with cryptography 46.0.4. No network is needed after installing the dependency.

```sh
python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell alternative: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest -v
python sam.py
```

The demo creates a synthetic record stating that all twelve tests passed, with recorded evidence that eleven passed and one was skipped. It checks a salted, domain-separated SHA-256 commitment and AES-256-GCM authentication, resolves hypotheses only within the supplied report's scope, appends an authorized correction, releases allowlisted information and tests simulated revocation. New keys, salts, nonces and record IDs mean the example commitment and ID vary between runs.

## Contents

| File | Purpose |
|---|---|
| `PROTOCOL.md` | SAM-1.0 normative initialization protocol as supplied by the principal |
| `sam.py` | Reference implementation and runnable synthetic demonstration |
| `test_sam.py` | 21 executable unit tests covering integrity, uncertainty, correction and authorization |
| `requirements.txt` | Tested dependency version |
| `TEST-RESULTS.txt` | Actual test log from package preparation |
| `DEMO-RESULT.json` | Actual sample run; contains only synthetic releasable data and demo metadata |
| `SECURITY.md` | Threat model, implementation boundaries and outstanding work |
| `.gitignore` | Excludes caches, local virtual environments, keys and secret files |

## Four-document model

| Document | Prototype mapping |
|---|---|
| A | In-process AES-256-GCM encrypted canonical JSON, salt and authenticated record ID |
| B | SHA-256 commitment over a domain tag, 32-byte random salt and original JSON; salt is inside A |
| C | In-memory verification and correction journal with ordered sequence numbers |
| D | Explicitly approved, allowlisted public projection |

All eight protocol states are defined. The synthetic verifier exercises asserted, unresolved, hypothetical, verified, contradicted, superseded and revoked states; sealed is represented by restricted encrypted storage, not by a general-purpose state engine. States describe propositions or permissions, not a universal truth value. The count verifier is domain-specific, not a general scientific or mathematical verification engine.

The example hypotheses need not be mutually exclusive or exhaustive in general. Missing or inconsistent tally evidence leaves the affected hypotheses unresolved; it does not prevent checking an independently supplied exit code.

## Git import

Extract this ZIP into an empty repository directory. All files are at the root; there is no wrapper folder, embedded `.git` directory, credential, or remote configuration.

```sh
git init -b main
git add .
git commit -m "Add SAM-1.0 protocol and tested reference implementation"
```

To publish to a repository you control, create an empty remote, then:

```sh
git remote add origin <your-repository-url>
git push -u origin main
```

No remote repository is created or modified by this archive. Choose a license before public distribution; no license grant is implied by this package.

## Evidence and limitations

The test log is evidence of the local test execution, not an independently reproduced audit. The sample result is newly computed during package preparation and does not substantiate any earlier unlogged hash or cryptographic execution claim. The prototype has no persistent storage, formal proof, production identity service, independent reviewer attestation, secure deletion mechanism or cross-platform memory synchronization. See `SECURITY.md`.

## Lean 4 formal model

The normative protocol remains [PROTOCOL.md](PROTOCOL.md). The Lean model is an executable formalization of the bounded, single-record reference implementation, not a proof of every informal SAM principle.

- [SAM/Evidence.lean](SAM/Evidence.lean): eight memory states, typed optional evidence, scoped H1–H4 verifier, missing/contradictory evidence and soundness.
- [SAM/Protocol.lean](SAM/Protocol.lean): A–D data types, principal/reviewer/observer authorization, integrity-receipt gating, revocation, correction, release, immutable origin and commitment, append-only journal, trace soundness.
- [SAM/Benchmark.lean](SAM/Benchmark.lean): exact field deletion, no false H1 resolution given a consistent latent tally, explicit abstention, baseline counterexamples and accounting.
- [SAM/Audit.lean](SAM/Audit.lean): axiom inspection for every named theorem.
- [Main.lean](Main.lean): executable fixtures and protocol trace.
- [index.html](index.html): browser workbench using real Web Crypto; see [formal scope and mapping](LEAN.md).

The source contains 60 named theorem declarations and 14 examples. This is a source count, **not a claim of a successful build**. The pinned toolchain is Lean 4.28.0, with no Mathlib or third-party Lean package dependency.

```sh
lake build
lake exe sam_demo
lake exe sam_demo --fixtures
lake env lean SAM/Audit.lean
```

See [Lean CI](https://github.com/enuminous/SAM/actions/workflows/lean.yml) for actual build and cross-runtime fixture parity evidence.
