import unittest
from quantedge.prospective_design import candidate, design, qualification, timing_review
from quantedge.experiment_registry import digest

class ProspectiveDesignTests(unittest.TestCase):
    def test_deterministic_blocked_design(self):
        a=design()
        self.assertEqual(a,design())
        self.assertEqual(a["sha256"],digest({k:v for k,v in a.items() if k!="sha256"}))
        self.assertEqual(a["proposed_evaluation_slots"],18)
        self.assertEqual(a["proposed_comparison_slots"],24)
        self.assertEqual(a["new_attempts_authorized"],0)
        for key in ("research_admission","production_admission","release_authorized","holdout_release_authorized"):
            self.assertIs(a[key],False)
        self.assertIsNone(candidate()["evaluation_window"])
        self.assertFalse(candidate()["candidate_approved"])

    def test_timing_and_route_fixtures(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["timing_cases"]),7)
        self.assertEqual(sum(x["status"]=="BLOCKED" for x in r["timing_cases"]),6)
        self.assertEqual(sum(x["outcome"]=="ROUTE_BLOCKED" for x in r["routes"]),3)
        for key in ("model_calls","economic_evaluations","actual_api_spend","real_orders"):
            self.assertEqual(r[key],0)

    def test_reject_non_fixture_inputs(self):
        full=tuple(range(1,26))
        for args in ((True,full,full,26),(25,list(full),full,26),
                     (25,full,full,True),(25,full,full[:-1]+(True,),26),
                     (25,full+(26,),full,26)):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    timing_review(*args)
