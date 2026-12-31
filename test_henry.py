import unittest
from henry import AttentionEvent, DocumentBridge, GateError, Henry

class HenryTests(unittest.TestCase):
    def setUp(self):
        self.doc = "Recursive memory preserves provenance. Unresolved claims remain open."
        self.henry = Henry({"paper": self.doc}, blackboard_ttl=10)
        self.logic, self.counter = self.henry.assign(
            [AttentionEvent("memory", "user_action", 0.8, "claim_review"),
             AttentionEvent("provenance", "document_open", 0.2, "retrieval")],
            alternatives=["governance", "verification"], now=100)

    def proposal(self, assignment=None, **updates):
        assignment = assignment or self.logic
        start = self.doc.index("Recursive")
        raw = {"assignment_id": assignment.assignment_id, "feeler": assignment.feeler,
               "kind": "claim", "text": "The document asserts that recursive memory preserves provenance.",
               "source_id": "paper", "source_start": start,
               "source_end": start + len("Recursive memory preserves provenance."),
               "source_quote": "Recursive memory preserves provenance.", "confidence": 0.7}
        raw.update(updates)
        return raw

    def test_logic_follows_observed_focus(self):
        self.assertEqual(self.logic.topic, "memory")
        self.assertEqual(self.logic.mode, "FOLLOW_FOCUS")

    def test_counterexample_diverges(self):
        self.assertNotEqual(self.counter.topic, self.logic.topic)
        self.assertEqual(self.counter.mode, "DIVERGE")

    def test_gate_admits_source_grounded_proposal(self):
        p = self.henry.receive(self.proposal())
        self.assertEqual(p.feeler, "logic")
        self.assertEqual(self.henry.exhibits()[0]["label"], "FEELER_PROPOSAL_NOT_VERIFIED")

    def test_tampered_quote_rejected(self):
        with self.assertRaises(GateError):
            self.henry.receive(self.proposal(source_quote="fabricated quote"))

    def test_unknown_assignment_rejected(self):
        with self.assertRaises(GateError):
            self.henry.receive(self.proposal(assignment_id="unknown"))

    def test_feeler_cannot_impersonate_other_assignment(self):
        with self.assertRaises(GateError):
            self.henry.receive(self.proposal(feeler="counterexample"))

    def test_invalid_confidence_rejected(self):
        with self.assertRaises(GateError):
            self.henry.receive(self.proposal(confidence=1.5))

    def test_expiry(self):
        self.henry.receive(self.proposal())
        self.assertEqual(len(self.henry.exhibits(now=105)), 1)
        self.assertEqual(self.henry.blackboard.expire(now=111), 1)

    def test_document_bridge_preserves_exact_spans(self):
        bridge = DocumentBridge.build(self.doc, "paper")
        self.assertEqual(bridge["claims"][0]["quote"], "Recursive memory preserves provenance.")
        self.assertIn("provenance", bridge["vocabulary"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
