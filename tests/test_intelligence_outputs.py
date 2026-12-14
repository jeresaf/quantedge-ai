from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest

from quantedge.intelligence_checkpoint import create as checkpoint_create,advance
from quantedge.intelligence_portability import export
from quantedge.intelligence_specialists import run
from quantedge.intelligence_architecture import SCENARIOS
from quantedge.intelligence_outputs import create,snapshot,record

def fixture(root,scenario,steps=10,cancel=False):
    path=root/(scenario+".db")
    state=checkpoint_create(path,scenario)
    for _ in range(steps):
        state=advance(path,state["cursor"],state["head"])
    if cancel:
        state=advance(path,state["cursor"],state["head"],cancel=True)
    bundle=root/(scenario+".json")
    sha=export(path,bundle)["checkpoint_sha256"]
    return bundle,sha,state

def commit(path,sha,state):
    return record(path,sha,state["cursor"],state["head"],state["next_output"]["sha256"])

class PersistentSpecialistOutputTests(unittest.TestCase):
    def test_all_routes_reopen_after_each_output(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for scenario,count in zip(SCENARIOS,(10,3,6,7)):
                bundle,sha,state=fixture(root,scenario)
                path=root/(scenario+"-outputs.db")
                current=create(bundle,path,sha)
                expected=run(state)
                for row in expected["outputs"]:
                    self.assertEqual(snapshot(path,sha),current)
                    self.assertEqual(current["next_output"],row)
                    current=commit(path,sha,current)
                self.assertEqual(current["outputs"],expected["outputs"])
                self.assertEqual(current["recorded_products"],count)
                self.assertEqual(current["recorded_skips"],10-count)
                self.assertEqual(current["status"],"RECORDED")
                self.assertEqual(current["head"],expected["head"])
                self.assertFalse(current["production_admission"])
                self.assertEqual(current["real_orders"],0)
                with self.assertRaises(PermissionError):
                    record(path,sha,current["cursor"],current["head"],"0"*64)
    def test_empty_and_cancelled_prefixes(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for scenario,steps,cancel in (("nominal",0,False),("risk_veto",3,True)):
                bundle,sha,state=fixture(root,scenario,steps,cancel)
                path=root/(scenario+"-outputs.db")
                current=create(bundle,path,sha)
                while current["next_output"] is not None:
                    current=commit(path,sha,current)
                self.assertEqual(current["outputs"],run(state)["outputs"])
                self.assertEqual(current["checkpoint_status"],state["status"])
                self.assertEqual(current["cursor"],0 if not cancel else 4)
    def test_concurrent_record_once(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",3)
            path=root/"outputs.db"
            before=create(bundle,path,sha)
            def attempt(_):
                try:
                    commit(path,sha,before)
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["COMMITTED","STALE"])
            self.assertEqual(snapshot(path,sha)["cursor"],1)
    def test_uncommitted_write_rollback(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",3)
            path=root/"outputs.db"
            before=create(bundle,path,sha)
            db=sqlite3.connect(path)
            db.execute("INSERT INTO specialist_output VALUES(1,'invalid')")
            db.close()
            self.assertEqual(snapshot(path,sha),before)
            self.assertEqual(commit(path,sha,before)["cursor"],1)
    def test_wrong_checkpoint_and_output_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,state=fixture(root,"nominal",3)
            _,other,_=fixture(root,"risk_veto",3)
            path=root/"outputs.db"
            before=create(bundle,path,sha)
            with self.assertRaises(ValueError):
                snapshot(path,other)
            with self.assertRaises(PermissionError):
                record(path,sha,0,before["head"],run(state)["outputs"][1]["sha256"])
            self.assertEqual(snapshot(path,sha),before)
    def test_tampered_dependencies_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",3)
            path=root/"outputs.db"
            before=create(bundle,path,sha)
            after=commit(path,sha,before)
            after=commit(path,sha,after)
            with self.assertRaises(FileExistsError):
                create(bundle,path,sha)
            self.assertEqual(snapshot(path,sha),after)
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("DELETE FROM specialist_output WHERE seq=1")
            with self.assertRaises(ValueError):
                snapshot(path,sha)
