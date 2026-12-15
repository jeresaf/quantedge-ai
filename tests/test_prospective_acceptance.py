import unittest
from quantedge.prospective_acceptance import components, reconcile, qualification, PROTOCOL
from quantedge.experiment_registry import digest
from deployment.protocol_review import load

def reseal(row):
    row["sha256"]=digest({k:v for k,v in row.items() if k!="sha256"})

class ProspectiveAcceptanceTests(unittest.TestCase):
    def test_consolidated_determinism(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual((r["fixture_cases"],r["accepted_cases"],r["blocked_cases"]),(60,16,44))
        self.assertTrue(r["admission_guard_denied"])
        self.assertTrue(r["reserved_period_denied"])
        self.assertEqual(r["new_attempts_authorized"],0)
        self.assertEqual(len(r["missing_protocol_references"]),12)

    def test_unbound_contract_and_report(self):
        c,r=components()
        c["provider"]["prospective_design_sha256"]="0"*64
        reseal(c["provider"])
        with self.assertRaises(ValueError):
            reconcile(load(PROTOCOL),c,r)
        c,r=components()
        r["data"]["sha256"]="0"*64
        with self.assertRaises(ValueError):
            reconcile(load(PROTOCOL),c,r)

    def test_authority_and_coverage_tampering(self):
        for name,key,value in (("provider","external_provider_allowlist",["unapproved"]),
                               ("risk","capital_allocated",True),("execution","execution_authorized",True)):
            with self.subTest(name=name,key=key):
                c,r=components()
                c[name][key]=value
                reseal(c[name])
                with self.assertRaises(ValueError):
                    reconcile(load(PROTOCOL),c,r)
        c,r=components()
        r["risk"]["cases"].pop()
        reseal(r["risk"])
        with self.assertRaises(ValueError):
            reconcile(load(PROTOCOL),c,r)

    def test_protocol_remains_unapproved(self):
        draft=load(PROTOCOL)
        draft["candidate"]["identity"]="unapproved"
        with self.assertRaises(ValueError):
            reconcile(draft,*components())
