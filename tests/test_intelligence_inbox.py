from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest

from quantedge.intelligence_checkpoint import create as checkpoint_create,advance
from quantedge.intelligence_portability import export
from quantedge.intelligence_architecture import SCENARIOS
from quantedge.intelligence_messaging import project
from quantedge.intelligence_inbox import create,snapshot,acknowledge

def fixture(root,scenario,steps=10,cancel=False):
    db=root/(scenario+".db")
    state=checkpoint_create(db,scenario)
    for _ in range(steps):
        state=advance(db,state["cursor"],state["head"])
    if cancel:
        state=advance(db,state["cursor"],state["head"],cancel=True)
    bundle=root/(scenario+".json")
    sha=export(db,bundle)["checkpoint_sha256"]
    return bundle,sha,state

def ack(db,sha,state):
    return acknowledge(db,sha,state["cursor"],state["head"],state["next_message"]["sha256"])

class PersistentInboxTests(unittest.TestCase):
    def test_complete_routes_reopen_every_ack(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for scenario in SCENARIOS:
                bundle,sha,state=fixture(root,scenario)
                db=root/(scenario+"-inbox.db")
                result=create(bundle,db,sha)
                for message in project(state)["messages"]:
                    self.assertEqual(snapshot(db,sha),result)
                    self.assertEqual(result["next_message"],message)
                    result=ack(db,sha,result)
                self.assertEqual(result["cursor"],17)
                self.assertEqual(result["status"],"ACKNOWLEDGED")
                self.assertIsNone(result["next_message"])
                self.assertEqual(result["real_orders"],0)
                self.assertFalse(result["production_admission"])
                with self.assertRaises(PermissionError):
                    acknowledge(db,sha,result["cursor"],result["head"],"0"*64)
    def test_cancelled_and_empty_prefix(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for scenario,steps in (("nominal",0),("risk_veto",3)):
                bundle,sha,state=fixture(root,scenario,steps,cancel=True)
                db=root/(scenario+"-inbox.db")
                result=create(bundle,db,sha)
                for _ in project(state)["messages"]:
                    result=ack(db,sha,result)
                self.assertEqual(result["status"],"ACKNOWLEDGED")
                self.assertEqual(result["checkpoint_status"],"CANCELLED")
                self.assertEqual(result["cursor"],0 if steps==0 else 5)
    def test_concurrent_ack_only_one_commits(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",4)
            db=root/"inbox.db"
            before=create(bundle,db,sha)
            def attempt(_):
                try:
                    ack(db,sha,before)
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["COMMITTED","STALE"])
            self.assertEqual(snapshot(db,sha)["cursor"],1)
    def test_uncommitted_write_rolls_back(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",3)
            db=root/"inbox.db"
            before=create(bundle,db,sha)
            conn=sqlite3.connect(db)
            conn.execute("INSERT INTO acknowledgement VALUES(1,'invalid')")
            conn.close()
            self.assertEqual(snapshot(db,sha),before)
            self.assertEqual(ack(db,sha,before)["cursor"],1)
    def test_wrong_checkpoint_and_message_no_mutation(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",4)
            _,other,_=fixture(root,"risk_veto",4)
            db=root/"inbox.db"
            before=create(bundle,db,sha)
            with self.assertRaises(ValueError):
                snapshot(db,other)
            with self.assertRaises(PermissionError):
                acknowledge(db,sha,0,before["head"],"0"*64)
            self.assertEqual(snapshot(db,sha),before)
    def test_tamper_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle,sha,_=fixture(root,"nominal",3)
            db=root/"inbox.db"
            before=create(bundle,db,sha)
            after=ack(db,sha,before)
            with self.assertRaises(FileExistsError):
                create(bundle,db,sha)
            self.assertEqual(snapshot(db,sha),after)
            with closing(sqlite3.connect(db)) as conn,conn:
                conn.execute("UPDATE acknowledgement SET receipt='{}'")
            with self.assertRaises(ValueError):
                snapshot(db,sha)
