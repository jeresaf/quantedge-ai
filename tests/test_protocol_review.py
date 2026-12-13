from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from deployment.protocol_review import inspect,load
from quantedge.admission import AdmissionBlocked,require_open

class ProtocolReviewTests(unittest.TestCase):
    def setUp(self):
        self.draft=load(Path(__file__).resolve().parents[1]/"evidence/prospective-protocol-draft-v1.json")

    def test_draft_has_no_authority(self):
        r=inspect(self.draft)
        self.assertEqual(r["proposed_evaluation_slots"],18)
        self.assertEqual(r["proposed_comparison_slots"],24)
        self.assertEqual(len(r["missing_references"]),12)
        self.assertEqual(r["new_attempts_authorized"],0)
        self.assertEqual(r["promotion"],"BLOCKED")

    def test_protected_and_overlapping_dates_rejected(self):
        p=deepcopy(self.draft)
        p["data"]["evaluation"]=["2025-02-01","2025-03-01"]
        with self.assertRaises(AdmissionBlocked):inspect(p)
        p["data"]["development"]=["2024-01-01","2024-12-31"]
        p["data"]["evaluation"]=["2024-12-01","2025-01-31"]
        with self.assertRaisesRegex(ValueError,"overlapping"):inspect(p)

    def test_reject_budget_and_authority_changes(self):
        for key,value in (("authorized_attempts",1),("economic_evaluation_slots",19),("reruns_allowed",True)):
            p=deepcopy(self.draft);p["budget"][key]=value
            with self.assertRaises(ValueError):inspect(p)

    def test_filled_references_do_not_authorize(self):
        p=deepcopy(self.draft)
        p["candidate"]["identity"]="fixture"
        p["candidate"]["spec_sha256"]="a"*64
        p["data"].update(development=["2024-01-01","2024-03-31"],
                         evaluation=["2024-04-01","2024-05-31"],
                         manifest_sha256="b"*64,unseen_data_attestation_sha256="c"*64)
        p["implementation_commit"]="d"*40
        p["evidence"]={key:"e"*64 for key in p["evidence"]}
        r=inspect(p)
        self.assertEqual(r["missing_references"],[])
        self.assertFalse(r["references_authenticated"])
        self.assertEqual(r["promotion"],"BLOCKED")
        with self.assertRaises(AdmissionBlocked):require_open()

    def test_duplicate_json_keys_rejected(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"draft.json";p.write_text('{"schema":1,"schema":1}')
            with self.assertRaisesRegex(ValueError,"duplicate"):load(p)
