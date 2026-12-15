import unittest
from deployment.scratch_workload_review import assess

def fixture():
    data={}
    for name,n,c in (("baseline",8,4),("extended",24,6)):
        data[name]={"classification":"INDEPENDENT_DISPOSABLE_SYNTHETIC_WORKLOAD",
                    "jobs":n,"concurrency":c,"operations":n*7,"idle_cycles":n*3,
                    "real_orders":0,"production_admission":False,"elapsed_seconds":1,
                    "trials":[{"fixture":i,"operations":7,"idle_cycles":3,
                               "real_orders":0,"evidence_sha256":"a"*64} for i in range(n)]}
    for name,clock in (("interruption","INJECTED_DEADLINE"),("real-clock-interruption","OBSERVED_UTC")):
        data[name]={"classification":"DISPOSABLE_CLAIM_HOLDER_DEATH_REHEARSAL",
                    "signal":"SIGKILL","lease_clock":clock,"status":"PASS","reserved":7,
                    "started":1,"terminal":"INTERRUPTED","trial":"UNRESOLVED","retry":False,
                    "real_orders":0,"production_admission":False,"elapsed_seconds":1}
    return data

class ScratchWorkloadTests(unittest.TestCase):
    def test_complete(self):
        r=assess(fixture())
        self.assertEqual(r["operations"],224)
        self.assertEqual(r["status"],"PASS")
        self.assertFalse(r["release_authorized"])
    def test_duplicate_fixture(self):
        d=fixture()
        d["extended"]["trials"][1]["fixture"]=0
        with self.assertRaises(ValueError):
            assess(d)
    def test_interruption_retry_rejected(self):
        d=fixture()
        d["real-clock-interruption"]["retry"]=True
        with self.assertRaises(ValueError):
            assess(d)
    def test_production_admission_rejected(self):
        d=fixture()
        d["baseline"]["production_admission"]=True
        with self.assertRaises(ValueError):
            assess(d)
