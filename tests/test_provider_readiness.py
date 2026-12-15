import unittest
from quantedge.provider_readiness import requirements,qualification,COUNTS
from quantedge.experiment_registry import digest

class ProviderReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=qualification()

    def test_requirements_disable_external_access(self):
        p=requirements()
        self.assertEqual(p["approved_providers"],[])
        self.assertEqual(p["actual_calls_ceiling"],0)
        self.assertEqual(p["actual_spend_ceiling"],0)
        self.assertIsNone(p["external_model_scores"])
        self.assertFalse(p["automatic_retry"])
        self.assertFalse(p["automatic_fallback"])

    def test_complete_reference_corpus(self):
        r=self.report
        self.assertEqual(r["counts"],COUNTS)
        self.assertEqual((r["case_count"],r["accepted"],r["denied"]),(58,36,22))
        self.assertEqual(len({x["id"] for x in r["cases"]}),58)
        self.assertTrue(all(x["expected"]==x["observed"] for x in r["cases"]))
        self.assertEqual(r["sha256"],digest({k:v for k,v in r.items() if k!="sha256"}))
        self.assertEqual(r["requirements_sha256"],requirements()["sha256"])
        self.assertEqual(r,qualification())

    def test_veto_and_cancel_coverage(self):
        rows=self.report["cases"]
        self.assertEqual(sum(x["category"]=="unrouted_role" and x["observed"]=="DENY" for x in rows),14)
        cancelled=[x for x in rows if x["category"]=="cancelled_monitor"]
        self.assertEqual([x["reference_response"]["product"]["recorded_roles"] for x in cancelled],list(range(10)))
        self.assertTrue(all(x["reference_response"]["product"]["cancelled"] for x in cancelled))

    def test_no_model_quality_or_authority_claim(self):
        r=self.report
        self.assertIsNone(r["external_model_scores"])
        for k in ("model_calls","actual_api_spend","economic_evaluations","real_orders"):
            self.assertEqual(r[k],0)
        for k in ("provider_connected","research_admission","production_admission","release_authorized"):
            self.assertIs(r[k],False)
