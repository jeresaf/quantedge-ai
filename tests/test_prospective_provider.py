import unittest
from quantedge.prospective_provider import policy, review_fixture, qualification
from quantedge.intelligence_budget import DEFAULT_LIMITS, usage
from quantedge.intelligence_providers import MAX_BYTES, PROVIDER
from quantedge.experiment_registry import digest

class ProspectiveProviderTests(unittest.TestCase):
    def test_disabled_external_policy(self):
        p=policy()
        self.assertEqual(p["sha256"],digest({k:v for k,v in p.items() if k!="sha256"}))
        self.assertEqual(p["external_provider_allowlist"],[])
        self.assertEqual(p["actual_spend_ceiling"],0)
        self.assertEqual(p["actual_calls_ceiling"],0)
        self.assertIsNone(p["approved_model"])
        self.assertFalse(p["retry"])
        self.assertFalse(p["fallback"])

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["cases"]),8)
        self.assertEqual(sum(x["result"]["status"]=="BLOCKED" for x in r["cases"]),6)
        for x in r["cases"]:
            self.assertFalse(x["result"]["reservation_created"])
            self.assertFalse(x["result"]["provider_invoked"])
            self.assertEqual(x["result"]["actual_api_spend"],0)

    def test_exact_boundary_and_one_unit_over(self):
        charge=usage(256,MAX_BYTES)
        exact={k:DEFAULT_LIMITS[k]-charge[k] for k in charge}
        self.assertEqual(review_fixture(PROVIDER,256,exact)["status"],"FIXTURE_ARITHMETIC_ACCEPTED")
        for k in exact:
            with self.subTest(k=k):
                r=review_fixture(PROVIDER,256,dict(exact,**{k:exact[k]+1}))
                self.assertEqual(r["status"],"BLOCKED")
                self.assertEqual(r["exceeded"],[k])

    def test_malformed_accounting(self):
        zero=dict.fromkeys(DEFAULT_LIMITS,0)
        for args in ((None,256,zero),(PROVIDER,True,zero),(PROVIDER,0,zero),
                     (PROVIDER,MAX_BYTES+1,zero),(PROVIDER,256,{}),
                     (PROVIDER,256,dict(zero,attempts=True)),
                     (PROVIDER,256,dict(zero,attempts=-1)),
                     (PROVIDER,256,dict(zero,attempts=11))):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    review_fixture(*args)
