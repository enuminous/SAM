"""Henry layer for SAM: deterministic attention, proposal routing, and Sofia gate.

This module does not run language models or establish truth. Feelers are external,
untrusted producers. Sofia validates structure, provenance, authorization, and
source spans; epistemic verification remains a separate procedure.
"""
from __future__ import annotations

import copy
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Iterable


class GateError(ValueError):
    pass


@dataclass(frozen=True)
class AttentionEvent:
    topic: str
    source: str
    weight: float
    kind: str


@dataclass(frozen=True)
class Assignment:
    assignment_id: str
    feeler: str
    topic: str
    mode: str
    attention_score: float
    created_at: float


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    assignment_id: str
    feeler: str
    kind: str
    text: str
    source_id: str
    source_start: int
    source_end: int
    source_quote: str
    confidence: float
    created_at: float


@dataclass
class Blackboard:
    ttl_seconds: float = 3600.0
    _items: list[dict] = field(default_factory=list)

    def add(self, proposal: Proposal, admitted_at: float | None = None) -> None:
        now = time.time() if admitted_at is None else admitted_at
        self._items.append({"proposal": proposal, "admitted_at": now,
                            "label": "FEELER_PROPOSAL_NOT_VERIFIED"})

    def active(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        self._items = [x for x in self._items
                       if now - x["admitted_at"] <= self.ttl_seconds]
        return copy.deepcopy(self._items)

    def expire(self, now: float | None = None) -> int:
        before = len(self._items)
        self.active(now)
        return before - len(self._items)


class HenryAttention:
    """Derives assignments from observed user/system activity, not feeler autonomy."""

    def __init__(self, divergence: float = 0.65):
        if not 0.0 <= divergence <= 1.0:
            raise ValueError("divergence must be in [0, 1]")
        self.divergence = divergence
        self.history: list[Assignment] = []

    def assign(self, events: Iterable[AttentionEvent],
               alternatives: Iterable[str] = (), now: float | None = None) -> tuple[Assignment, Assignment]:
        events = list(events)
        if not events:
            raise ValueError("at least one observed attention event is required")
        if any(not e.topic.strip() or not 0 <= e.weight <= 1 for e in events):
            raise ValueError("events require a topic and weight in [0, 1]")
        now = time.time() if now is None else now
        scores: dict[str, float] = {}
        for event in events:
            scores[event.topic] = scores.get(event.topic, 0.0) + event.weight
        focus = max(scores, key=lambda k: (scores[k], k))
        total = sum(scores.values()) or 1.0
        focus_score = scores[focus] / total
        candidates = sorted({x for x in alternatives if x.strip()} - {focus})
        # Divergence is deterministic: choose the least-attended supplied alternative.
        other = min(candidates, key=lambda x: (scores.get(x, 0.0), x)) if candidates else focus
        logic = Assignment(str(uuid.uuid4()), "logic", focus, "FOLLOW_FOCUS",
                           focus_score, now)
        counter = Assignment(str(uuid.uuid4()), "counterexample", other, "DIVERGE",
                             self.divergence, now)
        self.history.extend([logic, counter])
        return logic, counter


class SofiaGate:
    """Pure rule-based admission gate. Passing it is not factual verification."""

    FEELERS = {"logic", "counterexample"}
    KINDS = {"claim", "derivation_step", "counterexample", "question", "vocabulary"}
    REQUIRED = {"assignment_id", "feeler", "kind", "text", "source_id",
                "source_start", "source_end", "source_quote", "confidence"}

    def __init__(self, source_documents: dict[str, str],
                 authorized_feelers: Iterable[str] = ("logic", "counterexample")):
        self.sources = dict(source_documents)
        self.authorized = set(authorized_feelers)
        self.assignments: dict[str, Assignment] = {}

    def register_assignment(self, assignment: Assignment) -> None:
        if assignment.feeler not in self.authorized:
            raise GateError("assignment issuer is not authorized")
        self.assignments[assignment.assignment_id] = assignment

    def admit(self, raw: dict) -> Proposal:
        if set(raw) != self.REQUIRED:
            raise GateError("proposal fields do not match the declared schema")
        if raw["feeler"] not in self.authorized:
            raise GateError("unauthorized feeler")
        assignment = self.assignments.get(raw["assignment_id"])
        if assignment is None or assignment.feeler != raw["feeler"]:
            raise GateError("unknown or mismatched assignment")
        if raw["kind"] not in self.KINDS:
            raise GateError("unsupported proposal kind")
        if not isinstance(raw["text"], str) or not raw["text"].strip():
            raise GateError("proposal text is empty")
        if not isinstance(raw["confidence"], (int, float)) or isinstance(raw["confidence"], bool) or not 0 <= raw["confidence"] <= 1:
            raise GateError("confidence must be numeric in [0, 1]")
        source = self.sources.get(raw["source_id"])
        start, end = raw["source_start"], raw["source_end"]
        if source is None or type(start) is not int or type(end) is not int or start < 0 or end < start or end > len(source):
            raise GateError("invalid source reference")
        quote = raw["source_quote"]
        if not isinstance(quote, str) or source[start:end] != quote:
            raise GateError("quoted source span does not match the registered document")
        return Proposal(str(uuid.uuid4()), raw["assignment_id"], raw["feeler"],
                        raw["kind"], raw["text"], raw["source_id"], start, end,
                        quote, float(raw["confidence"]), time.time())


class DocumentBridge:
    """Builds source-grounded claim spans and a vocabulary index; makes no truth claims."""

    TOKEN = re.compile(r"\b[\w'-]{3,}\b", re.UNICODE)

    @classmethod
    def build(cls, document: str, source_id: str = "document") -> dict:
        claims = []
        for match in re.finditer(r"[^.!?\n]+(?:[.!?]|$)", document):
            quote = match.group(0)
            left = len(quote) - len(quote.lstrip())
            right = len(quote.rstrip())
            if right <= left:
                continue
            start = match.start() + left
            end = match.start() + right
            claims.append({"source_id": source_id, "start": start, "end": end,
                           "quote": document[start:end], "status": "ASSERTED_NOT_VERIFIED"})
        terms = sorted({m.group(0).casefold() for m in cls.TOKEN.finditer(document)})
        return {"claims": claims, "vocabulary": terms}


class Henry:
    """Small judge-side coordinator. It never executes or delegates decisions to feelers."""

    def __init__(self, source_documents: dict[str, str], blackboard_ttl: float = 3600.0):
        self.attention = HenryAttention()
        self.sofia = SofiaGate(source_documents)
        self.blackboard = Blackboard(blackboard_ttl)

    def assign(self, events: Iterable[AttentionEvent],
               alternatives: Iterable[str] = (), now: float | None = None) -> tuple[Assignment, Assignment]:
        assignments = self.attention.assign(events, alternatives, now)
        for assignment in assignments:
            self.sofia.register_assignment(assignment)
        return assignments

    def receive(self, raw_proposal: dict) -> Proposal:
        proposal = self.sofia.admit(raw_proposal)
        self.blackboard.add(proposal)
        return proposal

    def exhibits(self, now: float | None = None) -> list[dict]:
        return self.blackboard.active(now)
