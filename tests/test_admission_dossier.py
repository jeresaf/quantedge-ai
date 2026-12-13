from pathlib import Path
import unittest
from unittest.mock import patch
from deployment.admission_dossier import build
from quantedge.admission import require_open,AdmissionBlocked

EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"

class AdmissionDossierTests(unittest.TestCase):
    def test_real_retained_inputs_remain_blocked(self):
        r=build(EVIDENCE)
        self.assertEqual(r["history"]["logged_evaluation_executions"],706)
        self.assertEqual(r["history"]["original_verified_lower_bound"],118)
        self.assertEqual(len(r["gates"]),6)
        self.assertTrue(all(g["missing"] for g in r["gates"]))
        self.assertIsNone(r["security_review"])
        self.assertIsNone(r["original_ledger_review"])
        self.assertEqual(r["promotion"],"BLOCKED")
        self.assertEqual(r,build(EVIDENCE))
        with self.assertRaises(AdmissionBlocked):require_open()

    @patch("deployment.admission_dossier.security_review")
    @patch("deployment.admission_dossier.compare_originals")
    def test_optional_review_results_do_not_grant_access(self,original,security):
        original.return_value={"sha256":"a"*64}
        security.return_value={"sha256":"b"*64,"blocking_occurrences":63}
        r=build(EVIDENCE,owner_bundle=Path("fixture"),security=(Path("r"),Path("t"),"c"*40))
        self.assertEqual(r["gates"][1]["evidence_sha256"],"a"*64)
        self.assertEqual(r["gates"][4]["evidence_sha256"],"b"*64)
        self.assertIn("unresolved runtime security findings",r["gates"][4]["missing"])
        self.assertFalse(r["independent_authority_verified"])
        self.assertFalse(r["release_authorized"])
        self.assertEqual(r["new_attempts_authorized"],0)

    def test_missing_owner_bundle_fails_not_passes(self):
        with self.assertRaises((ValueError,OSError)):
            build(EVIDENCE,owner_bundle=EVIDENCE/"nonexistent-owner-bundle")
