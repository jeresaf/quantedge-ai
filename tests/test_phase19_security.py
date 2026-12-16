import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge import phase19_security as s
from quantedge.experiment_registry import canonical,digest

class SecurityHandoffTests(unittest.TestCase):
    def test_all_external_gates_remain_blocked(self):
        rows=s.gates()
        self.assertEqual(len(rows),9)
        self.assertEqual([r["gate"] for r in rows],list(s.inventory.BLOCKERS))
        self.assertTrue(all(r["status"]=="BLOCKED" and r["closure_established"] is False for r in rows))
    def test_authority_type_and_value_strict(self):
        s.authority(s.AUTHORITY)
        for change in ({"real_orders":False},{"production_admission":0},{"research_admission":True},{"promotion":"RELEASED"}):
            with self.assertRaises(ValueError):s.authority(dict(s.AUTHORITY,**change))
    def test_file_pin_and_digest(self):
        with TemporaryDirectory() as directory:
            p=Path(directory)/"report.json"
            row=dict(s.AUTHORITY,example="fixture");row["sha256"]=digest(row)
            raw=(canonical(row)+"\n").encode();p.write_bytes(raw)
            self.assertEqual(s.read(p,hashlib.sha256(raw).hexdigest()),row)
            with self.assertRaises(ValueError):s.read(p,"0"*64)
            row["example"]="changed";raw=(canonical(row)+"\n").encode();p.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"digest"):s.read(p,hashlib.sha256(raw).hexdigest())
    def test_resealed_authority_denied(self):
        with TemporaryDirectory() as directory:
            p=Path(directory)/"report.json";row=dict(s.AUTHORITY,production_admission=True)
            row["sha256"]=digest(row);raw=(canonical(row)+"\n").encode();p.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"authority"):s.read(p,hashlib.sha256(raw).hexdigest())
