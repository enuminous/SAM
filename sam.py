"""SAM-1.0: in-process reference implementation, not a security boundary."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class State(str, Enum):
    SEALED = "SEALED"
    UNRESOLVED = "UNRESOLVED"
    HYPOTHETICAL = "HYPOTHETICAL"
    ASSERTED = "ASSERTED"
    VERIFIED = "VERIFIED"
    CONTRADICTED = "CONTRADICTED"
    SUPERSEDED = "SUPERSEDED"
    REVOKED = "REVOKED"


class IntegrityError(ValueError):
    pass


class EvidenceError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    """Local canonical JSON encoding; not a cross-language canonicalization standard."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def commitment(salt: bytes, original: bytes) -> str:
    if len(salt) != 32:
        raise ValueError("commitment requires a 32-byte salt")
    return hashlib.sha256(b"SAM-1.0\x00" + salt + original).hexdigest()


@dataclass(frozen=True)
class SealedRecord:
    record_id: str
    nonce: bytes
    ciphertext: bytes
    digest: str


def seal(key: bytes, data: dict) -> SealedRecord:
    rid = str(uuid.uuid4())
    nonce = secrets.token_bytes(12)
    salt = secrets.token_bytes(32)
    raw = canonical(data)
    ciphertext = AESGCM(key).encrypt(nonce, salt + raw, rid.encode("ascii"))
    return SealedRecord(rid, nonce, ciphertext, commitment(salt, raw))


def unseal(key: bytes, record: SealedRecord) -> dict:
    # AES-GCM authenticates the encrypted payload and associated record identifier.
    plaintext = AESGCM(key).decrypt(record.nonce, record.ciphertext,
                                    record.record_id.encode("ascii"))
    salt, raw = plaintext[:32], plaintext[32:]
    if not hmac.compare_digest(commitment(salt, raw), record.digest):
        raise IntegrityError("commitment mismatch")
    return json.loads(raw)


HYPOTHESES = {
    "H1": "All twelve expected tests passed",
    "H2": "Runner succeeded with one or more skipped tests",
    "H3": "Runner failed (nonzero exit code)",
    "H4": "Test-count record is internally inconsistent",
}


def classify(report: dict) -> dict:
    """Audit the recorded counts, not the underlying software or report authenticity.

    An incomplete or invalid report is not sufficient to resolve unrelated claims.
    """
    fields = ("expected", "passed", "failed", "skipped", "exit_code")
    counts = {k: report[k] for k in fields if k in report}
    if any(type(v) is not int or v < 0 for v in counts.values()):
        raise EvidenceError("counts and exit code must be nonnegative integers")
    states = {k: State.UNRESOLVED.value for k in HYPOTHESES}
    tally_fields = ("expected", "passed", "failed", "skipped")
    complete = all(k in counts for k in tally_fields)
    consistent = complete and counts["expected"] == sum(counts[k] for k in tally_fields[1:])
    if complete:
        states["H4"] = State.CONTRADICTED.value if consistent else State.VERIFIED.value
    if "exit_code" in counts:
        states["H3"] = State.VERIFIED.value if counts["exit_code"] != 0 else State.CONTRADICTED.value
    if consistent:
        states["H1"] = (State.VERIFIED.value if counts["expected"] == 12 and counts["passed"] == 12
                        else State.CONTRADICTED.value)
        if "exit_code" in counts:
            states["H2"] = (State.VERIFIED.value if counts["exit_code"] == 0 and counts["skipped"] > 0
                            else State.CONTRADICTED.value)
    return {"scope": "internal properties of the supplied report only", "counts": counts,
            "hypotheses": states, "complete_consistent_tally": bool(consistent)}


class SAM:
    """Ephemeral, single-record prototype with simulated capability authorization.

    Python callers with direct process/object access can bypass these checks.
    Never use this class to protect real multi-user secrets.
    """
    def __init__(self, assertion: str, report: dict, source: str):
        self._key = AESGCM.generate_key(bit_length=256)
        self._admin = secrets.token_urlsafe(32)
        self._grants: set[str] = set()
        self._revoked: set[str] = set()
        self._sealed = seal(self._key, {"assertion": assertion, "report": report, "source": source})
        self._journal = [{"sequence": 1, "event": "ingest", "claim": assertion,
                          "source": source, "states": [State.ASSERTED.value, State.UNRESOLVED.value]}]
        self._result = None
        self._public = {"protocol": "SAM-1.0", "record_id": self._sealed.record_id,
                        "status": State.UNRESOLVED.value, "scope": "no release authorized"}

    @property
    def admin_token(self) -> str:
        """Bootstrap capability for the trusted owner of this in-process object."""
        return self._admin

    def _require(self, token: str, admin_only: bool = False) -> None:
        if token == self._admin:
            return
        if not admin_only and token in self._grants and token not in self._revoked:
            return
        raise PermissionError("authorization denied")

    def _append(self, event: str, **data: Any) -> None:
        self._journal.append({"sequence": len(self._journal) + 1, "event": event, **copy.deepcopy(data)})

    def grant(self, admin: str) -> str:
        self._require(admin, True)
        token = secrets.token_urlsafe(32)
        self._grants.add(token)
        self._append("grant", role="reviewer")
        return token

    def revoke(self, admin: str, reviewer: str) -> None:
        self._require(admin, True)
        if reviewer not in self._grants:
            raise PermissionError("unknown reviewer capability")
        self._revoked.add(reviewer)
        self._append("revoke", role="reviewer", state=State.REVOKED.value)

    def document_b(self) -> dict:
        return {"record_id": self._sealed.record_id, "algorithm": "SHA-256, salted, domain separated",
                "commitment": self._sealed.digest}

    def document_a(self, token: str) -> dict:
        self._require(token)
        return unseal(self._key, self._sealed)

    def document_c(self, token: str) -> list[dict]:
        self._require(token)
        return copy.deepcopy(self._journal)

    def document_d(self) -> dict:
        return copy.deepcopy(self._public)

    def hypotheses(self, token: str) -> dict:
        self._require(token)
        return {k: {"claim": claim, "state": (State.HYPOTHETICAL.value if self._result is None
                                               else self._result["hypotheses"][k])}
                for k, claim in HYPOTHESES.items()}

    def verify(self, reviewer: str) -> dict:
        self._require(reviewer)
        original = self.document_a(reviewer)
        result = classify(original["report"])
        self._result = copy.deepcopy(result)
        self._append("verify", procedure="SAM-COUNT-1", **result)
        return copy.deepcopy(result)

    def correct(self, admin: str) -> dict:
        """Supersede the initial claim only for the exact supported demo proposition."""
        self._require(admin, True)
        if self._result is None:
            raise EvidenceError("no verification result")
        original = self.document_a(admin)
        if original["assertion"] != "All twelve tests passed." or self._result["hypotheses"]["H1"] != State.CONTRADICTED.value:
            raise EvidenceError("this prototype cannot authorize that correction")
        if any(entry["event"] == "correct" for entry in self._journal):
            raise EvidenceError("assertion already superseded")
        counts = self._result["counts"]
        claim = (f"The supplied report records {counts['passed']} passed, {counts['failed']} failed, "
                 f"and {counts['skipped']} skipped out of {counts['expected']} expected tests. "
                 "Full passage of twelve tests is not established.")
        self._append("correct", supersedes=1, previous_state=State.SUPERSEDED.value,
                     claim=claim, state=State.VERIFIED.value, scope=self._result["scope"])
        return copy.deepcopy(self._journal[-1])

    def release(self, admin: str) -> dict:
        self._require(admin, True)
        if self._result is None:
            raise EvidenceError("no verification result")
        # Explicitly authorized, narrow output. No original text, source, key, or private report fields.
        self._public = {"protocol": "SAM-1.0", "record_id": self._sealed.record_id,
                        "status": "REPORT_CHECKED", "scope": self._result["scope"],
                        "counts": copy.deepcopy(self._result["counts"]),
                        "hypotheses": copy.deepcopy(self._result["hypotheses"])}
        self._append("release", fields=list(self._public))
        return self.document_d()


def demo() -> dict:
    sam = SAM("All twelve tests passed.", {"expected": 12, "passed": 11, "failed": 0,
              "skipped": 1, "exit_code": 0, "private_note": "synthetic private data"}, "synthetic runner")
    admin = sam.admin_token
    reviewer = sam.grant(admin)
    before = sam.hypotheses(reviewer)
    sam.verify(reviewer)
    correction = sam.correct(admin)
    public = sam.release(admin)
    sam.revoke(admin, reviewer)
    denied = False
    try:
        sam.document_a(reviewer)
    except PermissionError:
        denied = True
    return {"mode": "SESSION-ONLY", "document_b": sam.document_b(), "initial_hypotheses": before,
            "document_d": public, "correction": correction["claim"], "revoked_read_denied": denied,
            "qualification": "synthetic report only; no independent software verification"}


if __name__ == "__main__":
    print(json.dumps(demo(), indent=2, ensure_ascii=False))
