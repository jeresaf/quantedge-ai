from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest

from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_messaging import project
from quantedge.intelligence_specialists import run
from quantedge.intelligence_orchestrator import create,snapshot,advance

def step(path,state,cancel=False):
    return advance(path,state["cursor"],state["head"],cancel=cancel)

class UnifiedOrchestrationTests(unittest.TestCase):
    def test_all_routes_and_prefixes(self):
        with TemporaryDirectory() as tmp:
            for scenario,count in zip(SCENARIOS,(10,3,6,7)):
                p=Path(tmp)/scenario
                state=create(p,scenario)
                for cursor in range(11):
                    self.assertEqual(snapshot(p),state)
                    self.assertEqual(state["cursor"],cursor)
                    self.assertEqual(state["messages"],project(state["checkpoint"])["messages"])
                    self.assertEqual(state["outputs"],run(state["checkpoint"])["outputs"])
                    self.assertEqual([r["message_sha256"] for r in state["acknowledgements"]],
                                     [m["sha256"] for m in state["messages"]])
                    self.assertEqual(state["real_orders"],0)
                    self.assertFalse(state["production_admission"])
                    if cursor<10:
                        state=step(p,state)
                self.assertEqual(state["status"],rehearse(scenario)["outcome"])
                self.assertEqual(state["recorded_products"],count)
                self.assertEqual(len(state["acknowledgements"]),17)
                with self.assertRaises(PermissionError):
                    step(p,state)

    def test_all_cancellation_positions(self):
        with TemporaryDirectory() as tmp:
            for cursor in range(10):
                p=Path(tmp)/str(cursor)
                state=create(p,"risk_veto")
                for _ in range(cursor):
                    state=step(p,state)
                before=state
                state=step(p,state,cancel=True)
                self.assertEqual(state["status"],"CANCELLED")
                self.assertEqual(state["outputs"][:-1],before["outputs"])
                self.assertEqual(state["messages"][:len(before["messages"])],before["messages"])
                self.assertEqual(state["outputs"][-1]["role"],"MONITOR")
                self.assertEqual(snapshot(p),state)
                with self.assertRaises(PermissionError):
                    step(p,state)

    def test_failure_after_message_insert_rolls_back_all(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.db"
            state=step(p,create(p,"nominal"))
            # Force a late database error after route/message/ack insertion.
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("""CREATE TRIGGER fixture_failure BEFORE INSERT ON specialist_output
                              BEGIN SELECT RAISE(ABORT,'injected fixture failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                step(p,state)
            self.assertEqual(snapshot(p),state)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("DROP TRIGGER fixture_failure")
            after=step(p,state)
            self.assertEqual(after["cursor"],2)
            self.assertEqual(len(after["acknowledgements"]),1)

    def test_concurrent_transition(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.db"
            state=create(p,"nominal")
            def attempt(cancel):
                try:
                    step(p,state,cancel=cancel)
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,(False,True))),["COMMITTED","STALE"])
            self.assertEqual(snapshot(p)["cursor"],1)

    def test_missing_acknowledgement_or_output_rejected(self):
        with TemporaryDirectory() as tmp:
            for table in ("message","acknowledgement","specialist_output"):
                p=Path(tmp)/table
                state=create(p,"nominal")
                for _ in range(3):
                    state=step(p,state)
                with closing(sqlite3.connect(p)) as db,db:
                    db.execute("DELETE FROM "+table+" WHERE seq=1")
                with self.assertRaises(ValueError):
                    snapshot(p)
                with self.assertRaises(ValueError):
                    step(p,state)

    def test_no_overwrite_and_stale_head(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.db"
            state=create(p,"nominal")
            with self.assertRaises(FileExistsError):
                create(p,"risk_veto")
            with self.assertRaises(PermissionError):
                advance(p,0,"0"*64)
            self.assertEqual(snapshot(p),state)
