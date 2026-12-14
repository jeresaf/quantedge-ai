import unittest
from deployment.runtime_claim_race_review import assess,WORKERS

def fixture():
    rows={}
    for i,w in enumerate(WORKERS):
        rows[w]={"worker":w,"won":i==0,"job_id":"job" if i==0 else None,
                 "deadline":"deadline" if i==0 else None,"began_ns":10+i,"ended_ns":20+i}
    for runtime in ("debian","scratch"):
        for stage,status in (("claimed","CLAIMED"),("recovered","INTERRUPTED")):
            rows[runtime+"-"+stage]={"status":status,"job_id":"job","deadline":"deadline",
                "reserved":7,"started":0,"real_orders":0,"production_admission":False}
    return rows

class RuntimeClaimRaceTests(unittest.TestCase):
    def test_complete(self):
        r=assess([fixture() for _ in range(4)])
        self.assertEqual(r["winning_claims"],4)
        self.assertEqual(r["excluded_claims"],12)
    def test_duplicate_claim(self):
        data=[fixture() for _ in range(4)]
        data[0]["scratch-0"]["won"]=True
        with self.assertRaises(ValueError):
            assess(data)
    def test_unexpected_execution(self):
        data=[fixture() for _ in range(4)]
        data[0]["scratch-claimed"]["started"]=1
        with self.assertRaises(ValueError):
            assess(data)
