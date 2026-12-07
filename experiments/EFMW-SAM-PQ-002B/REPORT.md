# EFMW-SAM-PQ-002B — Immutable hypothesis commitments with dynamic evidence-based authorization

**Lux “Freya” Stone and Asa Rah** proposed the PQ-002 extension for collective review. They proposed committing to the original hypothesis set, updating authorization through evidence, testing leakage about undisclosed alternatives, and examining Unruh’s collapse-binding definition. **Matthew Chenoweth Wright / Monolithic LLC** originated EFMW-SAM-PQ-001. The scoped rule, control, implementation and synthetic tests below are this lab’s operationalization of their proposal. The repository suffix **002B** distinguishes this study from A. Beth Jones / TGS:ATE / ORION’s separately credited [master-reference experiment](../EFMW-SAM-PQ-002/REPORT.md).

**Executed 7 December 2026.** Valid signatures accompanied all 16 candidate grants. The scoped verifier admitted exactly the four grants whose evidence named the requested hypothesis. A public journal that names the branch under review can reveal which hidden scenario occurred, even before an observer receives an opening.

## What a grant means

The sole permission in this experiment is to **run a replication**. Every hypothesis begins and ends epistemically unresolved. A grant changes permission at one slot. A signed withdrawal removes that permission. Reconsideration requires fresh evidence bound to the current predecessor. Checking a Merkle opening is a separate operation. The demonstrator supplies openings experimentally and implements no recipient-delivery or access-control service.

A signed genesis binds an ordered four-slot Merkle root, vault ID, slot count, policy and public role keys. Each leaf hashes its vault, index, independent secret 32-byte salt and UTF-8 text encoded by the canonical JSON routine. Internal nodes have a separate domain tag. The scope of a hypothesis is its genesis digest and slot index. This identifies a position in the submitted inventory. Exhaustiveness of the researcher's inventory is an external premise.

The observer signs the genesis digest, predecessor, evidence slot, action and two labeled Boolean readings. The principal and reviewer sign a journal event that names the target slot, sequence, predecessor, action and digest of that exact signed receipt. The verifier checks both readings are true, the action is replication, all contexts and positions match, and the target equals the evidence slot. All signatures were generated and verified with OpenSSL. The principal and observer use separate ML-DSA-65 keys. The reviewer uses SLH-DSA-SHA2-128s. The same process controlled all three test keys. The journal exposes the receipt so an outside verifier can evaluate this limited rule.

## Signed-grant experiment

Every pairing of four grant slots and four evidence slots was signed. The comparison used precisely the same bytes and keys. The control performed the signature, policy, action, checkpoint, range and evidence checks and omitted the final equality between the two slots.

| Verifier | Matching grants accepted / 4 | Wrong-slot grants accepted / 12 |
|---|---:|---:|
| Control omitting slot equality | 4 | 12 |
| Verifier requiring slot equality | 4 | 0 |

The archived counterexample requests slot 0 with an observer receipt for slot 1. The public replay verifies all three signatures and the evidence digest before reporting the slot mismatch. Twelve further checks exercised missing or altered signatures, either missing positive reading, wrong action, wrong genesis, wrong predecessor and changes to the opening text, index, salt or path. The accepted branch went through grant → withdrawal → fresh grant under one genesis. Replay against the final trusted head rejected a truncated history. The original opening still verified.

**Evidence provenance boundary.** The same signed bytes were also evaluated under two external-origin assumptions. In one, the readings really came from slot 0. In the other, an observer mislabeled readings from slot 1 as slot 0. Both evaluations authorized slot 0. Independent replay establishes what the observer attested and whether that statement met the policy. Establishing where a physical measurement came from requires another source of evidence. Likewise, the caller supplies the canonical genesis and latest head. An old head, equivocation between observers, signer compromise, or false readings require controls outside this study.

## What the model proves

The [SMT-LIB model](obligations.smt2) has unbounded integer slot identifiers, an array of current permissions and an array recording the evidence slot backing each permission. Authentication, action/context agreement and checkpoint freshness are premises. For any slot count and any finite sequence of accepted grants and withdrawals from empty permissions, **each currently authorized slot is backed by a receipt naming that slot**.

The proof is by induction on the accepted history. Initially the permission set is empty. A grant at slot *i* requires the receipt to name *i*, and changes only that entry. A withdrawal removes the permission at *i* and leaves other entries alone. Z3 checked the base and both preservation obligations for an arbitrary queried slot. It also refuted acceptance of a mismatched grant, found witnesses for a correctly scoped grant and for a wrong-slot control grant, and refuted equality of two transcripts with different public slot fields. The [solver output](solver-output.txt) records five unsatisfiable queries and two satisfiable controls.

The proof applies to the stated policy model. The Python verifier was exercised with real signatures. The link between that code and the model is by inspection and testing. We have no machine-checked implementation-refinement or end-to-end cryptographic security proof. The signature adapter and canonical JSON encoding are reused from the [earlier experiment](../EFMW-SAM-PQ-002/run.py).

## What selective disclosure reveals

| View | Information available in this profile |
|---|---|
| Journal only | Vault and root identifiers link events. Genesis reveals exact slot count, policy and role keys. Events reveal order, operation, target slot, action, evidence slot, both readings and whether permission is currently active. Digests and signatures are visible. |
| Journal plus one opening | In addition, the reader learns the selected slot’s entire text and salt, position and two sibling hashes (128 digest bytes total for four leaves). The path verifies membership against the original root. |
| Reader who then opens the branch named in an event | The reader learns the union of both openings. In the fixture worlds the opened slots became either {0, 1} or {0, 2}. Repeated openings can be linked to the same inventory and share path hashes. |

**Matched public metadata.** We held the opening at slot 0 and the grant/evidence slot at 1. The unopened text at slot 1 was 18 bytes in one world and 4,098 bytes in the other. After fresh salts, vault identifiers and signatures, both canonical public journals were 58,307 bytes, and both journals plus the first opening were 58,705 bytes. Neither serialized first view contained any unopened plaintext or raw salt as a literal. These are length, field and literal-presence measurements for synthetic ASCII inputs. The full byte strings differ. An inference from correlations, background knowledge or cryptanalysis can escape these measurements.

**Revealing public schedule.** A second pair assigned the short-text world a grant at slot 1 and the long-text world a grant at slot 2. An observer who knows that assignment identifies the world directly from the serialized public event, before opening either target. This worked in both cases. More generally, the public-slot values have disjoint support under this rule, so classification succeeds with probability one for any salts or signatures. With equally likely worlds, the schedule reveals one bit. If the schedule itself is permitted metadata, this is leakage *through* the permitted field. If the schedule is meant to stay private, this profile fails that requirement.

We have no proof of hiding against adaptively chosen openings with equal permitted metadata, no simulation-based leakage bound, and no quantum-adversary reduction. The fixture was executed on classical hardware using post-quantum signature algorithms. Unruh’s collapse-binding definition concerns quantum binding. The separate privacy question has precedent in zero-knowledge sets. Neither result supplies a security proof for this composition. The evidence supports a policy invariant, a reproducible integration result and an explicit privacy boundary. It establishes no new cryptographic primitive. [Unruh, EUROCRYPT 2016](https://kodu.ut.ee/~unruh/publications/collapse.html) · [Micali, Rabin and Kilian, Zero-Knowledge Sets](https://people.csail.mit.edu/silvio/Selected%20Scientific%20Papers/Zero%20Knowledge/Zero-Knowledge_Sets.pdf)

## Replay

Run the following from this directory in a checkout of the repository. Python 3 and OpenSSL 3.5+ with both signature algorithms are required. The proof checker uses the Z3 executable or system shared library. The measured environment was Python 3.12.16, OpenSSL 3.5.9 and Z3 4.13.3. The signed [public fixture](public-fixture.json.gz) and [checkpoint](checkpoint.json) let a separate process replay the archived grant history and wrong-slot candidate without private keys, unopened salts or undisclosed texts. Obtain an authenticated copy of the checkpoint for an application with a real trust boundary. The published checkpoint is a reproduction input.

```sh
python3 run.py verify
python3 check_model.py
python3 run.py run /tmp/sam-pq-002b-fresh
python3 run.py verify /tmp/sam-pq-002b-fresh
```

Choose a fresh output directory for each generation. [results.json](results.json) contains every matrix decision, negative control, replay state and disclosure observation. Raw key generation, salts and signatures vary. Two complete runs with fresh inputs in the same environment yielded identical results JSON and different checkpoints. Only the first run’s signed public fixture and checkpoint are archived. Independent third-party replication remains open.
