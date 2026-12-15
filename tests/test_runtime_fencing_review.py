import unittest
from deployment.runtime_fencing_review import assess

def fixture():
    data={}
    for d in ("forward","reverse"):
        base={"job_id":d,"reserved":7,"started":1,"real_orders":0,"production_admission":False,"state_sha256":"a"*64}
        data[d+"-holder"]={"status":"HOLDER_READY","job_id":d}
        data[d+"-contend"]={**base,"status":"LIVE_CLAIM_EXCLUDED"}
        r={**base,"status":"INTERRUPTED_NO_RETRY","terminal":"INTERRUPTED","trial":"UNRESOLVED","lease_clock":"INJECTED_DEADLINE"}
        data[d+"-recover"]={**r,"stale_rejections":["heartbeat","worker_start","stage_begin","finish"]}
        data[d+"-verify"]={**r,"stale_rejections":None}
    return data

class RuntimeFencingTests(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(assess(fixture())["stale_authority_rejections"],8)
    def test_missing_rejection(self):
        d=fixture()
        d["reverse-recover"]["stale_rejections"].pop()
        with self.assertRaises(ValueError):
            assess(d)
    def test_state_changed(self):
        d=fixture()
        d["forward-verify"]["state_sha256"]="b"*64
        with self.assertRaises(ValueError):
            assess(d)
