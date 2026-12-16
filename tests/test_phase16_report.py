from contextlib import closing
from copy import deepcopy
import hashlib
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from quantedge import phase16_report as p
from quantedge.experiment_registry import canonical

class ConsolidatedPaperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name)/"bundle";cls.packet=p.create(cls.root)
        cls.pin=hashlib.sha256((cls.root/"packet.json").read_bytes()).hexdigest()
    def copy(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        dst=Path(tmp.name)/"bundle";shutil.copytree(self.root,dst)
        return dst
    def test_inventory_and_parity(self):
        r=self.packet;v=r["overview"]
        self.assertEqual((v["allocation_vetoes"],v["source_review_vetoes"],v["verified_recovery_copies"]),(2,1,4))
        self.assertEqual((v["nominal_simulated_fills"],v["nominal_order_transitions"]),(4,6))
        self.assertEqual(r["bound_portfolio"]["state"],r["allocations"]["nominal"]["state"])
        self.assertEqual(r["economic_evaluations"],0)
        self.assertFalse(r["execution_authorized"])
    def test_read_only_verification_and_exact_pin(self):
        before={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in self.root.iterdir()}
        r=p.verify(self.root,self.pin)
        self.assertEqual(r["overview"],self.packet["overview"])
        self.assertEqual(before,{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in self.root.iterdir()})
        with self.assertRaises(ValueError):p.verify(self.root,"0"*64)
    def test_missing_recovery_denied(self):
        dst=self.copy();(dst/"restored-daily.db").unlink()
        with self.assertRaises(ValueError):p.verify(dst,self.pin)
    def test_tampered_retained_journal_denied(self):
        dst=self.copy()
        with closing(sqlite3.connect(dst/"restored-manual.db")) as db,db:
            db.execute("UPDATE paper_event SET result='{}' WHERE seq=1")
        with self.assertRaises(ValueError):p.verify(dst,self.pin)
    def test_resealed_summary_not_authority(self):
        dst=self.copy();row=deepcopy(self.packet)
        row["overview"]["research_admission"]=True
        row["overview"]=p.seal({k:v for k,v in row["overview"].items() if k!="sha256"})
        row=p.seal({k:v for k,v in row.items() if k!="sha256"})
        raw=(canonical(row)+"\n").encode();(dst/"packet.json").write_bytes(raw)
        with self.assertRaisesRegex(ValueError,"retained evidence mismatch"):
            p.verify(dst,hashlib.sha256(raw).hexdigest())
    def test_veto_destination_and_exclusive_creation(self):
        dst=self.copy();(dst/"denied-portfolio.db").touch()
        with self.assertRaises(ValueError):p.verify(dst,self.pin)
        with self.assertRaises(FileExistsError):p.create(self.root)
