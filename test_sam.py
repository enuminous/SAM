import dataclasses
import unittest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sam import SAM, State, EvidenceError, IntegrityError, seal, unseal, classify, demo


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)
        self.record = seal(self.key, {"hello": "world"})

    def test_roundtrip(self):
        self.assertEqual(unseal(self.key, self.record), {"hello": "world"})

    def test_wrong_key(self):
        with self.assertRaises(InvalidTag):
            unseal(AESGCM.generate_key(bit_length=256), self.record)

    def test_modified_ciphertext(self):
        c = self.record.ciphertext
        with self.assertRaises(InvalidTag):
            unseal(self.key, dataclasses.replace(self.record, ciphertext=bytes([c[0]^1])+c[1:]))

    def test_wrong_commitment(self):
        with self.assertRaises(IntegrityError):
            unseal(self.key, dataclasses.replace(self.record, digest="0"*64))

    def test_wrong_record_id(self):
        with self.assertRaises(InvalidTag):
            unseal(self.key, dataclasses.replace(self.record, record_id="other"))

    def test_randomized_commitment(self):
        self.assertNotEqual(self.record.digest, seal(self.key, {"hello": "world"}).digest)


class EpistemicTests(unittest.TestCase):
    def setUp(self):
        self.report = {"expected":12,"passed":11,"failed":0,"skipped":1,"exit_code":0,"private_note":"secret"}
        self.sam = SAM("All twelve tests passed.", self.report, "synthetic source")
        self.admin = self.sam.admin_token
        self.reviewer = self.sam.grant(self.admin)

    def test_initial_hypotheses(self):
        self.assertTrue(all(h["state"] == "HYPOTHETICAL" for h in self.sam.hypotheses(self.reviewer).values()))

    def test_no_premature_release(self):
        self.assertEqual(self.sam.document_d()["status"], "UNRESOLVED")
        with self.assertRaises(EvidenceError):
            self.sam.release(self.admin)

    def test_no_premature_correction(self):
        with self.assertRaises(EvidenceError):
            self.sam.correct(self.admin)

    def test_resolve_synthetic(self):
        self.assertEqual(self.sam.verify(self.reviewer)["hypotheses"],
                         {"H1":"CONTRADICTED","H2":"VERIFIED","H3":"CONTRADICTED","H4":"CONTRADICTED"})

    def test_partial_evidence(self):
        result = classify({"exit_code": 0})["hypotheses"]
        self.assertEqual(result, {"H1":"UNRESOLVED","H2":"UNRESOLVED","H3":"CONTRADICTED","H4":"UNRESOLVED"})

    def test_contradiction_isolation(self):
        result = classify({**self.report, "expected":13})["hypotheses"]
        self.assertEqual(result, {"H1":"UNRESOLVED","H2":"UNRESOLVED","H3":"CONTRADICTED","H4":"VERIFIED"})

    def test_invalid_counts(self):
        for val in [-1, True, 1.5, "11"]:
            with self.subTest(val=val), self.assertRaises(EvidenceError):
                classify({**self.report, "passed":val})

    def test_counterexample_all_passed(self):
        result = classify({**self.report,"passed":12,"skipped":0})["hypotheses"]
        self.assertEqual(result["H1"], "VERIFIED")
        self.assertEqual(result["H2"], "CONTRADICTED")

    def test_correction_preserves_history(self):
        self.sam.verify(self.reviewer)
        correction = self.sam.correct(self.admin)
        self.assertEqual(correction["supersedes"], 1)
        self.assertEqual(correction["previous_state"], "SUPERSEDED")
        self.assertEqual(self.sam.document_c(self.admin)[0]["claim"], "All twelve tests passed.")
        self.assertEqual(self.sam.document_a(self.admin)["assertion"], "All twelve tests passed.")
        with self.assertRaises(EvidenceError):
            self.sam.correct(self.admin)

    def test_unauthorized_read(self):
        for method in [self.sam.document_a, self.sam.document_c, self.sam.verify, self.sam.hypotheses]:
            with self.subTest(method=method.__name__), self.assertRaises(PermissionError):
                method("unauthorized")

    def test_reviewer_cannot_escalate(self):
        for method, args in [(self.sam.grant, (self.reviewer,)), (self.sam.revoke,(self.reviewer,self.reviewer)),
                             (self.sam.correct,(self.reviewer,)), (self.sam.release,(self.reviewer,))]:
            with self.subTest(method=method.__name__), self.assertRaises(PermissionError):
                method(*args)

    def test_public_projection(self):
        self.sam.verify(self.reviewer)
        public = self.sam.release(self.admin)
        self.assertNotIn("private_note", str(public))
        self.assertNotIn("secret", str(public))
        self.assertNotIn("synthetic source", str(public))
        self.assertNotIn("assertion", public)
        self.assertEqual(public["counts"]["passed"],11)

    def test_revocation_retains_authorized_publication(self):
        self.sam.verify(self.reviewer)
        public = self.sam.release(self.admin)
        self.sam.revoke(self.admin,self.reviewer)
        for method in [self.sam.document_a,self.sam.document_c,self.sam.verify,self.sam.hypotheses]:
            with self.subTest(method=method.__name__), self.assertRaises(PermissionError):
                method(self.reviewer)
        self.assertEqual(self.sam.document_d(), public)
        self.assertEqual(self.sam.document_a(self.admin)["report"]["passed"],11)

    def test_returned_values_are_copies(self):
        self.sam.verify(self.reviewer)
        self.sam.release(self.admin)
        self.sam.document_d()["counts"]["passed"] = 12
        self.sam.document_c(self.admin)[0]["claim"] = "modified"
        self.assertEqual(self.sam.document_d()["counts"]["passed"],11)
        self.assertEqual(self.sam.document_c(self.admin)[0]["claim"], "All twelve tests passed.")

    def test_demo(self):
        self.assertTrue(demo()["revoked_read_denied"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
