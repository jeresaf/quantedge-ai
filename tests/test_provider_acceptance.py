import unittest
from copy import deepcopy
from quantedge.provider_acceptance import components,reconcile
from quantedge.prospective_acceptance import qualification
from quantedge.experiment_registry import digest

def reseal(row):
    row["sha256"]=digest({k:v for k,v in row.items() if k!="sha256"})

class ProviderAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p,cls.r=components()
        cls.prospective=qualification()

    def test_consolidated(self):
        r=reconcile(self.p,self.r,self.prospective)
        self.assertEqual(r,reconcile(self.p,self.r,self.prospective))
        self.assertEqual((r["named_fixture_cases"],r["accepted_cases"],r["denied_cases"],r["uncertain_cases"]),(219,82,132,5))
        self.assertEqual((r["race_trials"],r["race_contenders"],r["race_winners"],r["race_denied"]),(4,16,8,8))
        self.assertTrue(r["admission_guard_denied"])
        self.assertTrue(r["reserved_period_denied"])

    def test_resealed_policy_denied(self):
        p=deepcopy(self.p)
        p["adapter"]["external_calls_ceiling"]=1
        reseal(p["adapter"])
        with self.assertRaises(ValueError):
            reconcile(p,self.r,self.prospective)

    def test_report_tampering_denied(self):
        for name,field,value in (("readiness","model_calls",1),("integration","serial_uncertain",0),
                                 ("response","accepted",37),("credentials","provider_connected",True)):
            with self.subTest(name=name,field=field):
                r=deepcopy(self.r)
                r[name][field]=value
                reseal(r[name])
                with self.assertRaises(ValueError):
                    reconcile(self.p,r,self.prospective)

    def test_prior_admission_denied(self):
        p=deepcopy(self.prospective)
        p["holdout_release_authorized"]=True
        reseal(p)
        with self.assertRaises(ValueError):
            reconcile(self.p,self.r,p)
