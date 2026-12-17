import io
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from deployment import phase21_review as r

class ReviewGuards(unittest.TestCase):
    def test_strict_json_duplicate(self):
        with self.assertRaises(ValueError):
            r.parse(b'{"x":1,"x":2}')

    def test_type_strict_authority(self):
        with self.assertRaises(ValueError):
            r.exact({"production_admission":0},{"production_admission":False})

    def test_seal_tamper(self):
        d=r.seal({"production_admission":False})
        r.verify_seal(d)
        d["production_admission"]=True
        with self.assertRaises(ValueError):
            r.verify_seal(d)

    def test_manifest_missing_and_tampered(self):
        f={"a":b"foo","SHA256SUMS":(r.sha(b"foo")+"  a\n").encode()}
        self.assertEqual(r.manifest(f),1)
        for bad in (dict(f,a=b"x"),dict(f,b=b"extra"),dict(f,SHA256SUMS=f["SHA256SUMS"]*2)):
            with self.assertRaises(ValueError):
                r.manifest(bad)

    def test_zip_inventory_and_pin(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"test.zip"
            for names in (["a"],["a","a"],["../a"],["a","b"]):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore",UserWarning)
                    with zipfile.ZipFile(p,"w") as z:
                        for name in names:z.writestr(name,b"foo")
                pin=r.sha(p.read_bytes())
                if names==["a"]:
                    self.assertEqual(r.inventory_zip(p,{"a"},pin),{"a":b"foo"})
                else:
                    with self.assertRaises(ValueError):r.inventory_zip(p,{"a"},pin)
                with self.assertRaises(ValueError):r.inventory_zip(p,{"a"},"0"*64)

    def test_preparation_cannot_elevate(self):
        body={"classification":"PHASE21A_ENGINEERING_EVIDENCE_RECONCILED_ONLY","independent_D7":"BLOCKED",**r.AUTHORITY}
        p=r.prepare(r.seal(body))
        self.assertFalse(p["apply_supported"])
        self.assertFalse(p["configuration_applied"])
        self.assertEqual(p["service_inventory"]["broker"]["proposed_uid"],11009)
        self.assertTrue(all(x["egress"]=="DENY" and x["host"] is None for x in p["service_inventory"].values()))
        with self.assertRaises(ValueError):r.prepare(r.seal(dict(body,production_admission=True)))

if __name__=="__main__":unittest.main()
