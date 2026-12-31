# SAM-PQC-REMEDIATION-001 — Post-Quantum Cryptography Migration and Assurance

**Issued:** 2026-12-31  
**Trigger:** User-supplied text of the 2026-12-30 USG Follow-Up Joint Statement on Post-Quantum Cryptography  
**Status:** SAM policy and engineering guidance; not a claim that SAM has completed migration or that the undisclosed frontier-SI findings have been independently reproduced.

## 1. Purpose and epistemic boundary

This document adds a post-quantum cryptography (PQC) remediation policy to SAM. It translates the cited USG priorities into an actionable inventory, migration, verification and recordkeeping process.

SAM records the statement as an **ASSERTED policy source**. Its claims about undisclosed mathematical discoveries remain **UNRESOLVED** from the public evidence available here. The statement is sufficient to trigger prudent inventory and migration planning; it is not sufficient to claim that any named algorithm has been practically broken, or to infer an undisclosed attack method.

The policy distinguishes:
- **Cryptographic transition:** replacing vulnerable public-key algorithms with standardized PQC or approved interim alternatives.
- **Cryptographic agility:** making algorithms, parameters, providers and key identifiers replaceable without redesigning the entire system.
- **Assurance:** verifying actual deployed configuration, interoperability, lifecycle and rollback controls rather than accepting a plan or declaration as proof.

## 2. Scope and priority

Use the following priorities as a triage baseline, subject to system-specific exposure and value assessment.

### Priority 0 — immediate mitigation and migration planning

Inventory and mitigate:
- DSA signatures.
- Deprecated Diffie–Hellman groups 22, 23 and 24.
- Elliptic-curve pairing-based cryptography.

Where these are present in sensitive systems, disable or remove negotiation where operationally safe, replace with approved algorithms, or apply documented compensating controls until transition is complete. Do not leave weak legacy options enabled merely for convenience.

### Priority 1 — accelerated elliptic-curve transition

Inventory and plan accelerated replacement of prime-field elliptic-curve algorithms other than P-384 or P-521, including:
- ECDH using P-256.
- ECDSA using P-256.
- Ed25519.

The statement's temporary distinction for P-384 and P-521 is not a declaration of permanent post-quantum security. Track them as transition dependencies and follow current NIST/NSA/CISA policy and deadlines.

### Risk ordering within each priority

Prioritize systems using all of the following:
1. Sensitivity and value of protected assets.
2. Confidentiality lifetime and harvest-now/decrypt-later exposure.
3. Whether keys anchor identity, authentication, software signing, firmware, certificates or trust infrastructure.
4. External exposure and adversary reachability.
5. Algorithm and parameter exposure.
6. Migration lead time, vendor dependency and operational criticality.

Do not use asset value alone to rank systems when algorithm exposure or long-term confidentiality differs.

## 3. Required remediation workflow

### R1 — discover and inventory

Create a cryptographic inventory for each service, product, endpoint, device and data flow. Record:
- Protocol and use case (TLS, SSH, IPsec/IKE, VPN, PKI, code signing, firmware, document signing, authentication, KMS/HSM, backup or application-specific).
- Algorithm, parameter/group, implementation and provider.
- Key and certificate identifiers, owner, location and lifecycle.
- Negotiated as well as configured algorithms.
- Data sensitivity, retention period and exposure.
- Dependencies, vendor support, interoperability constraints and transition owner.
- Evidence source, observation time, reviewer and confidence.

Include dormant systems, embedded devices, offline signing, disaster-recovery environments, test infrastructure and third-party services. A policy document or software bill of materials alone is not proof of the deployed cryptographic configuration.

### R2 — contain and prioritize

For each affected use:
- Disable vulnerable algorithms and deprecated groups where safe and supported.
- Remove weak algorithms from negotiation lists and fallback paths.
- Restrict exposed endpoints and privileged access while migration is pending.
- Add compensating protections where immediate replacement is infeasible.
- Record exceptions with owner, rationale, affected assets, compensating control, expiry date and explicit acceptance authority.
- Reassess exceptions on a defined cadence and after material vendor or threat updates.

Do not silently downgrade to an unapproved algorithm to preserve connectivity. Fail safely or isolate the affected path when no approved option exists.

### R3 — migrate to approved post-quantum standards

Select algorithms by function and current authoritative guidance:
- **ML-KEM (FIPS 203):** key establishment/encapsulation; it is not a digital-signature algorithm.
- **ML-DSA (FIPS 204):** digital signatures.
- **SLH-DSA (FIPS 205):** stateless hash-based digital signatures.

Use current NIST standards and current NSA CNSA guidance for the system's category. Do not invent a custom PQC scheme or substitute a research prototype for a standardized, approved implementation.

Where an approved transition profile requires or permits hybrid key establishment, use the specified standardized composition and ensure that downgrade behavior, transcript binding and authentication are correctly implemented. Hybrid operation is not automatically safe merely because two algorithms are present.

### R4 — preserve operational security

Migration plans must address:
- Certificate and trust-chain issuance, validation, renewal and revocation.
- Key generation, custody, backup, rotation, destruction and recovery.
- HSM/KMS and hardware-root-of-trust support.
- Firmware, boot chain, code-signing and update validation.
- Protocol message sizes, fragmentation, latency and resource limits.
- Cross-vendor interoperability and staged deployment.
- Disaster recovery and offline operation.
- Logging that does not disclose private keys or sensitive metadata.

Rotate or replace affected keys and certificates according to the relevant threat and trust model. Changing an algorithm does not retroactively protect ciphertext already captured by an adversary.

### R5 — test, verify and close

A migration is not complete until evidence demonstrates:
- Vulnerable algorithms and groups are absent from actual negotiation and active configuration.
- Approved replacement algorithms are used in the intended paths.
- Authentication and identity binding remain correct.
- Downgrade and fallback behavior are tested.
- Revocation, expiry, rotation, recovery and incident response work.
- Performance and interoperability requirements are met.
- Independent reviewers can reproduce the evidence.

Record each finding as ASSERTED, UNRESOLVED, HYPOTHETICAL, VERIFIED, CONTRADICTED, SUPERSEDED, REVOKED or SEALED as appropriate. A scanner report is evidence of what that scanner observed under its scope; it does not prove the absence of undiscovered assets or hidden negotiation paths.

## 4. SAM-specific assessment

The current SAM-1.0 reference implementation uses:
- AES-256-GCM for in-process authenticated encryption.
- Salted, domain-separated SHA-256 commitments.
- No asymmetric signature or key-establishment primitive in the core `sam.py` implementation.

Therefore, the supplied USG statement's named public-key algorithm list does **not** directly identify an algorithm currently used by the SAM core. This is a bounded source-code observation, not a whole-deployment inventory or certification.

The existing EFMW-SAM-PQ-002 experiment uses ML-DSA-65 and SLH-DSA-SHA2-128s through the local OpenSSL environment. Its report describes a bounded exploratory experiment, not a production implementation or independent security audit. It does not use ML-KEM. The experiment must not be represented as proof that the complete SAM system is PQC-migrated.

The current AES-256-GCM and SHA-256 uses are not named for immediate replacement in the supplied statement. Retain them only subject to current NIST guidance, sound implementation, key/nonce lifecycle and future policy review. Do not conflate the public-key migration warning with a claim that all symmetric encryption and hash functions are broken.

Before any production deployment, inventory every external integration, TLS/SSH connection, signing path, certificate chain, dependency and host configuration. SAM's current in-process prototype is not a production security boundary.

## 5. Evidence records and audit trail

For every remediation item, preserve a structured record containing:
- Stable asset and finding identifiers.
- Source statement/version and exact source location.
- Affected algorithm and use.
- Risk rationale and priority.
- Proposed and implemented control.
- Owner, reviewer and authorization.
- Test procedure, environment, output and timestamp.
- Exceptions, expiry and compensating controls.
- State transitions and superseding records.

Do not overwrite an earlier finding when a configuration changes. Append a new observation and link it to the prior record. A VERIFIED state must state exactly what was verified, by whom, using which procedure, over what scope and at what time.

## 6. Immediate SAM project actions

1. Add a cryptographic dependency and algorithm inventory for the repository and its build/test environment.
2. Record the current core implementation as using AES-256-GCM and SHA-256, with no public-key operation in `sam.py`.
3. Record EFMW-SAM-PQ-002 separately as an ML-DSA/SLH-DSA exploratory signature experiment; verify the exact runtime/provider and supported algorithm names in the execution environment.
4. Add CI checks or reproducible scans for accidental introduction of deprecated algorithms and unapproved cryptographic dependencies. Treat static scans as partial evidence, not proof of deployment state.
5. Define a PQC migration profile for any future networked SAM service before it is exposed.
6. Obtain independent review of the threat model, implementation and migration evidence before making production-security claims.

## 7. Non-claims

This document does not claim:
- That the undisclosed frontier-SI discoveries are publicly reproducible.
- That DSA, the named DH groups, pairing cryptography, P-256 or Ed25519 have been practically broken by AI.
- That P-384 or P-521 are permanently safe or post-quantum.
- That adding ML-DSA or SLH-DSA to an experiment makes SAM production-ready.
- That this repository has completed a deployed-system PQC inventory or migration.
- That a passing unit test, source scan or signed record proves external truth or complete asset coverage.

## 8. References

- USG Follow-Up Joint Statement on Post-Quantum Cryptography, 2026-12-30 (source text supplied for this update).
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA).
- NIST FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA).
- NIST Cryptographic Algorithm Validation Program and Cryptographic Algorithm Transition guidance.
- NSA Commercial National Security Algorithm Suite 2.0 guidance and current transition advisories.

