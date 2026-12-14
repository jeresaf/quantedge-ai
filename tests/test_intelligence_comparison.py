import unittest
from unittest.mock import patch
from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import rehearse
from quantedge.intelligence_checkpoint import view,validate
from quantedge.intelligence_budget import DEFAULT_LIMITS
from quantedge.intelligence_comparison import compare,PROFILES

def fixture(scenario="nominal"):
    plan=rehearse(scenario)
    return view(plan,plan["events"],validate(plan,plan["events"]))

class ProviderComparisonTests(unittest.TestCase):
    def test_real_offline_profiles(self):
        r=compare(fixture(),"SUPERVISOR")
        self.assertEqual([x["profile"] for x in r["records"]],list(PROFILES))
        self.assertEqual([x["status"] for x in r["records"]],
                         ["SUCCEEDED","SUCCEEDED","INVALID_RESPONSE","INVALID_RESPONSE","INVALID_RESPONSE","TIMED_OUT","PROCESS_FAILED"])
        self.assertEqual(r["accepted_count"],2)
        self.assertTrue(r["accepted_products_agree"])
        self.assertTrue(r["comparison_complete"])
        self.assertEqual(r["charged"]["attempts"],7)
        self.assertFalse(r["production_admission"])
        self.assertEqual(r["actual_api_spend"],0)
        for row in r["records"]:
            self.assertEqual(row["sha256"],digest({k:v for k,v in row.items() if k!="sha256"}))
    def test_budget_denial_no_launch(self):
        with patch("quantedge.intelligence_comparison.execute") as execute:
            r=compare(fixture(),"SUPERVISOR",{**DEFAULT_LIMITS,"attempts":0})
            execute.assert_not_called()
        self.assertFalse(r["comparison_complete"])
        self.assertFalse(r["accepted_products_agree"])
        self.assertEqual(r["charged"]["attempts"],0)
    def test_single_attempt_no_consensus(self):
        r=compare(fixture(),"SUPERVISOR",{**DEFAULT_LIMITS,"attempts":1})
        self.assertEqual(r["accepted_count"],1)
        self.assertFalse(r["accepted_products_agree"])
        self.assertEqual(r["remaining"]["attempts"],0)
    def test_skipped_and_invalid_ceiling(self):
        with self.assertRaises(PermissionError):
            compare(fixture("data_gap"),"RESEARCH")
        with self.assertRaises(ValueError):
            compare(fixture(),"SUPERVISOR",{**DEFAULT_LIMITS,"attempts":True})
