import copy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.d13_research_handoff import extract_archive,protocol_packet,REFERENCES
from deployment.protocol_review import load
from quantedge.prospective_design import candidate
from quantedge.prospective_execution import contract
from quantedge.prospective_acceptance import PROTOCOL

class D13ResearchHandoffTests(unittest.TestCase):
    def test_wrong_archive_pin_rejected_before_extraction(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)
            with self.assertRaisesRegex(ValueError,"ZIP pin"):
                extract_archive(b"wrong",path)
            self.assertEqual(list(path.iterdir()),[])

    def test_all_protocol_references_remain_missing(self):
        p=load(PROTOCOL)
        result=protocol_packet(p,candidate(),contract())
        self.assertEqual({x["reference"] for x in result["reference_requests"]},set(REFERENCES))
        self.assertEqual(len(result["reference_requests"]),12)
        self.assertEqual((result["proposed_evaluation_slots"],result["proposed_comparison_slots"]),(18,24))
        self.assertFalse(result["references_authenticated"])
        self.assertFalse(result["confirmatory_inference"])

    def test_unapproved_protocol_cannot_populate_reference(self):
        p=load(PROTOCOL)
        p["candidate"]["identity"]="proposed"
        with self.assertRaises(ValueError):
            protocol_packet(p,candidate(),contract())

    def test_candidate_and_execution_scope_bound(self):
        p=load(PROTOCOL)
        c=candidate()
        c["candidate_approved"]=True
        with self.assertRaises(ValueError):
            protocol_packet(p,c,contract())
        e=contract()
        e["scope"]="combined"
        with self.assertRaises(ValueError):
            protocol_packet(p,candidate(),e)
