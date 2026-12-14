from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantedge.intelligence_guarded import create,snapshot,advance,record_notice
from quantedge.intelligence_specialists import ADAPTERS

def step(p,s,cancel=False):
    return advance(p,s["cursor"],s["head"],cancel=cancel)

def finish(p,s):
    for _ in range(10):
        if s["status"]!="PENDING":
            return s
        s=step(p,s)
    return s

class GuardedSupervisorTests(unittest.TestCase):
    def test_all_routes_stop_at_first_block(self):
        expected={"nominal":(10,"FIXTURE_AGREEMENT_ONLY",0),
                  "data_gap":(2,"BLOCKED_SPECIALIST_VETO",1),
                  "validation_veto":(4,"BLOCKED_CRITIC_CHALLENGE",2),
                  "risk_veto":(6,"BLOCKED_SPECIALIST_VETO",1)}
        with TemporaryDirectory() as tmp:
            for scenario,(cursor,disposition,reviews) in expected.items():
                p=Path(tmp)/scenario
                s=create(p,scenario)
                while s["status"]=="PENDING":
                    s=step(p,s)
                    self.assertEqual(snapshot(p),s)
                self.assertEqual(s["cursor"],cursor)
                self.assertEqual(s["disposition"],disposition)
                self.assertEqual(s["outstanding_reviews"],reviews)
                self.assertEqual(len(s["latest"]["orchestration"]["outputs"]),cursor)
                self.assertEqual(s["real_orders"],0)
                self.assertFalse(s["production_admission"])
                with self.assertRaises(PermissionError):
                    step(p,s)

    def test_blocked_route_cannot_invoke_later_role(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=finish(p,create(p,"validation_veto"))
            with patch.dict(ADAPTERS,{"VALIDATION":lambda *_:self.fail("blocked role invoked")}):
                with self.assertRaises(PermissionError):
                    step(p,s)
            self.assertEqual(snapshot(p),s)

    def test_notice_completion_does_not_unblock(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=finish(p,create(p,"validation_veto"))
            original=s["latest"]
            while s["next_requirement"]:
                s=record_notice(p,s["cursor"],s["head"],s["next_requirement"]["sha256"])
            self.assertEqual(s["notice_cursor"],2)
            self.assertEqual(s["outstanding_reviews"],2)
            self.assertEqual(s["latest"],original)
            self.assertFalse(s["independent_review_verified"])
            for cancel in (False,True):
                with self.assertRaises(PermissionError):
                    step(p,s,cancel)

    def test_cancellation_all_nominal_positions(self):
        with TemporaryDirectory() as tmp:
            for cursor in range(10):
                p=Path(tmp)/str(cursor)
                s=create(p,"nominal")
                for _ in range(cursor):
                    s=step(p,s)
                s=step(p,s,True)
                self.assertEqual(s["status"],"CANCELLED")
                self.assertTrue(s["latest"]["consensus"]["resolution"]["cancellation_preserved"])
                self.assertEqual(snapshot(p),s)
                with self.assertRaises(PermissionError):
                    step(p,s)

    def test_late_failure_rolls_back_entire_evidence_record(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=step(p,create(p,"data_gap"))
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("""CREATE TRIGGER fixture_failure AFTER INSERT ON guarded_transition
                              BEGIN SELECT RAISE(ABORT,'injected failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                step(p,s)
            self.assertEqual(snapshot(p),s)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("DROP TRIGGER fixture_failure")
            self.assertEqual(step(p,s)["status"],"BLOCKED")

    def test_competing_transitions_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=create(p,"nominal")
            def attempt(cancel):
                try:
                    step(p,s,cancel)
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,(False,True))),["COMMITTED","STALE"])
            after=snapshot(p)
            self.assertEqual(after["cursor"],1)
            with self.assertRaises(FileExistsError):
                create(p,"data_gap")
            self.assertEqual(snapshot(p),after)

    def test_tampered_history_and_notice_rejected(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=finish(p,create(p,"risk_veto"))
            s=record_notice(p,s["cursor"],s["head"],s["next_requirement"]["sha256"])
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("UPDATE escalation_notice SET record='{}'")
            with self.assertRaises(ValueError):
                snapshot(p)
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            finish(p,create(p,"nominal"))
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("UPDATE guarded_transition SET record='{}' WHERE seq=2")
            with self.assertRaises(ValueError):
                snapshot(p)
