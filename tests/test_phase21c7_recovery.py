"""Strict local recovery contracts, not a substitute for actual hosted native tests."""
from pathlib import Path
from unittest import mock
import tempfile
import unittest
from types import SimpleNamespace
from deployment import phase21b_boundary as b
from deployment import phase21c7_recovery as c


class RecoveryContract(unittest.TestCase):
    def setUp(self):
        self.commit="a"*40
        self.pins=[b.sha(str(i).encode()) for i in range(5)]
        self.report=c.receipt(self.commit,list(c.CASES),*self.pins)

    def test_exact_case_receipt(self):
        with mock.patch.object(c.h6,"validate_public") as public:
            result=c.verify(self.report,self.commit,b.sha(b.encoded(self.report)),Path("fixture.zip"))
            public.assert_called_once()
            self.assertEqual(result["native_cases"],47)
            self.assertEqual(result["actual_broker_sigkill_count"],6)
            self.assertNotEqual(result["broker_uid"],result["openbao_uid"])

    def test_scope_tamper_rejected_even_resealed(self):
        for patch in ({"production_admission":True},{"native_openbao_restarted":True},
                      {"actual_broker_sigkill_count":True},{"actual_cross_host_transfer":True},
                      {"cases":list(c.CASES[:-1])},{"source_sha256":{}},
                      {"broker_uid":c.BAO_UID},{"native_store_persistent":True}):
            bad=dict(self.report,**patch)
            bad.pop("sha256");bad=b.seal(bad)
            with self.assertRaises(ValueError):
                c.verify(bad,self.commit,b.sha(b.encoded(bad)),Path("fixture.zip"))

    def test_external_pin_required(self):
        with self.assertRaises(ValueError):
            c.verify(self.report,self.commit,"0"*64,Path("fixture.zip"))

    def test_generation_inventory(self):
        for x in (True,0,3,"1","../1"):
            with self.assertRaises(ValueError):
                c.bundle(Path("."),x)
        self.assertEqual(c.bundle(Path("."),2),Path("broker-credentials/2"))

    def test_file_metadata_rejects_unsafe(self):
        for uid,gid,mode,size in ((1,c.BROKER_UID,0o100440,60),(0,c.BAO_UID,0o100440,60),
                                  (0,c.BROKER_UID,0o100640,60),(0,c.BROKER_UID,0o120440,60),
                                  (0,c.BROKER_UID,0o100440,0)):
            p=mock.Mock()
            p.lstat.return_value=SimpleNamespace(st_uid=uid,st_gid=gid,st_mode=mode,st_size=size)
            with self.assertRaises(ValueError):c.check_file(p,c.BROKER_UID)

    def test_token_control_characters_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"data"
            with mock.patch.object(c,"check_file",return_value=p):
                for token in ("", "A B", "A\nB", "A\tB","A"*1025):
                    p.write_text(token)
                    with self.assertRaises(ValueError):c.read_token(p,c.BROKER_UID)
                p.write_text("synthetic-token")
                self.assertEqual(c.read_token(p,c.BROKER_UID),"synthetic-token")


if __name__=="__main__":
    unittest.main()
