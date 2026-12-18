"""Local cold-store contract tests; native processes require hosted fixture."""
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import os
import tempfile
import unittest
from deployment import phase21b_boundary as b
from deployment import phase21c8_durable as c


class ColdStore(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.store=self.root/"source"
        self.store.mkdir()
        (self.store/"nested").mkdir()
        (self.store/"nested"/"_value").write_bytes(b"fixture ciphertext bytes")
        (self.store/"_empty").write_bytes(b"")
        self.snap=self.root/"backup"
        self.pin1=b.sha(b"checkpoint")
        self.bind1=b.sha(b"binding")
        self.pin=c.snapshot(self.store,self.snap,self.pin1,self.bind1,1)

    def test_restore_exact_fresh(self):
        target=self.root/"restored"
        c.restore(self.snap,target,self.pin,self.pin1,self.bind1,1)
        self.assertEqual(c.inventory(self.store),c.inventory(target))
        with self.assertRaises(ValueError):
            c.restore(self.snap,target,self.pin,self.pin1,self.bind1,1)

    def test_wrong_authority_no_publication(self):
        dst=self.root/"failed"
        for pin,cp,binding,generation in (("0"*64,self.pin1,self.bind1,1),
                         (self.pin,b.sha(b"new"),self.bind1,1),(self.pin,self.pin1,b.sha(b"new"),1),
                         (self.pin,self.pin1,self.bind1,2)):
            with self.assertRaises(ValueError):
                c.restore(self.snap,dst,pin,cp,binding,generation)
            self.assertFalse(dst.exists())

    def test_tamper_no_publication(self):
        (self.snap/"store"/"nested"/"_value").write_bytes(b"tampered")
        target=self.root/"failed"
        with self.assertRaises(ValueError):
            c.restore(self.snap,target,self.pin,self.pin1,self.bind1,1)
        self.assertFalse(target.exists())

    def test_unexpected_entry_rejected(self):
        (self.snap/"unexpected").touch()
        with self.assertRaises(ValueError):
            c.verify_snapshot(self.snap,self.pin,self.pin1,self.bind1,1)

    def test_symlink_and_hardlink_rejected(self):
        p=self.store/"nested"/"_value"
        link=self.store/"link"
        link.symlink_to(p)
        with self.assertRaises(ValueError):c.inventory(self.store)
        link.unlink()
        os.link(p,link)
        with self.assertRaises(ValueError):c.inventory(self.store)

    def test_path_restrictions(self):
        for p in ("/absolute","../x","x/../y","x//y","x/./y","x\\bad","x\n","",True):
            with self.assertRaises(ValueError):c.relative(p)

    def test_manifest_pin_resealing_rejected(self):
        (self.snap/"manifest.json").write_bytes(b"{}\n")
        with self.assertRaises(ValueError):
            c.verify_snapshot(self.snap,self.pin,self.pin1,self.bind1,1)


class GuardContract(unittest.TestCase):
    def setUp(self):
        self.server=SimpleNamespace(upstream={"gateway":("context","current-fixture")})
    def guard(self,answers,material=True):
        call=mock.Mock(side_effect=answers)
        return c.DurableGuard(Path("."),self.server,lambda _:material,call),call
    def test_native_current_and_retired_denied(self):
        guard,call=self.guard([(200,{"data":{"metadata":{"version":2}}}),(403,{}),(403,{})])
        with mock.patch.object(c.c7,"read_token",return_value="retired-fixture"):
            self.assertTrue(guard({}))
        self.assertEqual(call.call_count,3)
    def test_no_probe_on_bad_material(self):
        guard,call=self.guard([],False)
        self.assertFalse(guard({}))
        call.assert_not_called()
    def test_native_down_sealed_stale_and_revived_denied(self):
        for answers in ([ConnectionRefusedError()],[(503,{})],[(403,{})],
            [(200,{"data":{"metadata":{"version":1}}})],
            [(200,{"data":{"metadata":{"version":2}}}),(403,{}),(200,{})]):
            guard,_=self.guard(answers)
            with mock.patch.object(c.c7,"read_token",return_value="retired-fixture"):
                self.assertFalse(guard({}))


class EvidenceContract(unittest.TestCase):
    def test_exact_inventory_and_scope(self):
        commit="a"*40;pins=[b.sha(str(i).encode()) for i in range(7)]
        report=c.receipt(commit,list(c.c7.CASES),list(c.CASES),*pins)
        with mock.patch.object(c.h6,"validate_public"):
            self.assertEqual(c.verify(report,commit,b.sha(b.encoded(report)),Path("public.zip"))["native_cases"],56)
            for delta in ({"production_admission":True},{"actual_cross_host_transfer":True},
                          {"actual_cold_backup_bytes_exported":True},{"actual_native_restart_count":True},
                          {"baseline_c7_cases":list(c.c7.CASES[:-1])},{"cases":[]},
                          {"current_snapshot_manifest_sha256":pins[-2]}):
                tamper=dict(report,**delta);tamper.pop("sha256");tamper=b.seal(tamper)
                with self.assertRaises(ValueError):c.verify(tamper,commit,b.sha(b.encoded(tamper)),Path("public.zip"))


if __name__=="__main__":
    unittest.main()
