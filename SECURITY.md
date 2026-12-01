# Security and verification boundaries

This is a single-record, single-process teaching and research prototype. Do not use it as a secrets vault or deploy it as a production multi-user access-control system.

- AES-256-GCM is provided by the `cryptography` library. Nonces are independently generated at random for each seal. Record identifiers are associated data. The commitment uses SHA-256 over a fixed domain tag, a 32-byte random salt and canonical JSON. Its opening requires authorized access to the salt and data; the current public interface does not export an opening. The JSON serialization is local to Python, not a standardized interoperable format.
- An authenticated ciphertext or matching digest establishes a bounded integrity property. It does not prove source authenticity, timestamp accuracy, external truth, proof correctness or independently witnessed existence. No trusted timestamp or signature is implemented.
- The admin capability is exposed to the trusted owner at construction via a property. All capabilities and keys are process-local. Arbitrary Python code with object access, a debugger or memory access can bypass these checks. No authenticated identity, secure process isolation, independent principal/reviewer relationship, concurrency safety, rate limiting or production-grade token lifecycle is provided.
- Journal entries append through the prototype API but are mutable within the trusted process. They are not a signed, immutable or externally witnessed ledger. The original report's bytes are preserved by the encrypted record, and returned public and journal values are defensive copies.
- Revocation denies subsequent API access; it cannot recover material already read, revoke published conclusions, or guarantee deletion of cached data. Python does not provide secure memory erasure here.
- Document D is an explicit allowlist of synthetic counts, metadata and hypothesis statuses. It is not a general privacy or de-identification engine; even allowlisted metadata could be sensitive in another application.
- The classifier only checks internal properties of a supplied report. It does not run twelve external tests, authenticate their runner, or independently verify an underlying system. Its hypothesis vocabulary and correction rule are intentionally restricted to the synthetic scenario.
- No persistent storage is provisioned. The archived public demo result and test log are reproducibility artifacts, not a deployment of SAM persistence. No independent replication or formal verification has occurred.

## Before deployment

Specify a threat model; introduce authenticated principal and reviewer identities; implement isolated persistent stores and key management; design signed and independently anchored verification records; define standardized commitment openings; implement retention and revocation policies; add domain-specific verifiers and explicit uncertainty semantics; test concurrency and failure recovery; then arrange independent security review and reproducibility testing.
