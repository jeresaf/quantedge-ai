import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge import phase20_register as g
from quantedge.experiment_registry import digest

class AdmissionRegisterTests(unittest.TestCase):
    def test_initial_blocked(self):
        r=g.register("1"*40);self.assertEqual(len(r["gates"]),9)
        self.assertEqual(g.validate(r),r)
        self.assertEqual(r["closed_gates"],0)
    def test_collect_requires_pin_and_no_overwrite(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"evidence";p.write_bytes(b"fixture");pin=hashlib.sha256(p.read_bytes()).hexdigest()
            r=g.register("1"*40)
            with self.assertRaises(ValueError):g.collect(r,"D1","SCAN",p,"0"*64)
            s=g.collect(r,"D1","SCAN",p,pin)
            self.assertEqual(s["gates"]["D1"]["engineering_status"],"EVIDENCE_COLLECTED")
            self.assertFalse(s["gates"]["D1"]["closure_established"])
            self.assertEqual(r["gates"]["D1"]["evidence"],[])
            with self.assertRaises(ValueError):g.collect(s,"D1","SCAN",p,pin)
    def test_resealed_closed_denied(self):
        r=g.register("1"*40);r["gates"]["D1"]["closure_established"]=True
        r["sha256"]=digest({k:v for k,v in r.items() if k!="sha256"})
        with self.assertRaises(ValueError):g.validate(r)
    def test_resealed_authority_denied(self):
        r=g.register("1"*40);r["production_admission"]=True
        r["sha256"]=digest({k:v for k,v in r.items() if k!="sha256"})
        with self.assertRaises(ValueError):g.validate(r)
