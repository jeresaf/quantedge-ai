import concurrent.futures
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import create,snapshot,advance
from quantedge.admission import AdmissionBlocked,require_open

class IntelligenceCheckpointTests(unittest.TestCase):
    def test_reopen_and_replay_all_fixed_scenarios(self):
        with TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                path=Path(tmp)/scenario
                state=create(path,scenario)
                self.assertEqual(state["cursor"],0)
                for _ in range(10):
                    self.assertEqual(snapshot(path),state)
                    state=advance(path,state["cursor"],state["head"])
                expected=rehearse(scenario)
                self.assertEqual(state["events"],expected["events"])
                self.assertEqual(state["status"],expected["outcome"])
                with self.assertRaises(PermissionError):
                    advance(path,state["cursor"],state["head"])
                self.assertEqual(snapshot(path),state)

    def test_cancel_is_terminal_and_monitored(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            state=advance(path,state["cursor"],state["head"])
            old=state
            state=advance(path,state["cursor"],state["head"],cancel=True)
            self.assertEqual(state["status"],"CANCELLED")
            self.assertEqual(state["events"][-1]["role"],"MONITOR")
            self.assertEqual(state["events"][-1]["previous"],old["head"])
            self.assertEqual(snapshot(path),state)
            for cancel in (True,False):
                with self.assertRaises(PermissionError):
                    advance(path,state["cursor"],state["head"],cancel=cancel)

    def test_stale_concurrent_writers(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            def attempt():
                try:
                    advance(path,state["cursor"],state["head"])
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(lambda _:attempt(),range(2))),["COMMITTED","STALE"])
            self.assertEqual(snapshot(path)["cursor"],1)

    def test_uncommitted_transition_rolls_back(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            db=sqlite3.connect(path)
            db.execute("INSERT INTO transition VALUES(1,'invalid')")
            db.close()
            self.assertEqual(snapshot(path),state)
            self.assertEqual(advance(path,0,state["head"])["cursor"],1)

    def test_tamper_and_existing_destination(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            with self.assertRaises(FileExistsError):
                create(path,"risk_veto")
            advance(path,0,state["head"])
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE transition SET receipt='{}'")
            with self.assertRaises(ValueError):
                snapshot(path)

    def test_frozen_authority(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            state=advance(path,0,state["head"],cancel=True)
            for key in ("agent_implementations_invoked","model_calls","economic_evaluations","real_orders"):
                self.assertEqual(state[key],0)
            self.assertFalse(state["holdout_accessed"])
            self.assertFalse(state["production_admission"])
            self.assertEqual(state["promotion"],"BLOCKED")
            with self.assertRaises(AdmissionBlocked):
                require_open()
