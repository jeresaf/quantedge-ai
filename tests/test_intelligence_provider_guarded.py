from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantedge.intelligence_provider_guarded import create,snapshot,reserve,advance,recover,finish
from quantedge.intelligence_budget import DEFAULT_LIMITS

def step(p,s,**kwargs):
    return advance(p,s["policy"]["sha256"],s["cursor"],s["head"],**kwargs)

class ProviderGuardedTests(unittest.TestCase):
    def test_all_routes(self):
        with TemporaryDirectory() as tmp:
            for scenario,count,status in (("nominal",10,"FIXTURE_AGREEMENT_ONLY"),
                    ("data_gap",2,"BLOCKED"),("validation_veto",4,"BLOCKED"),("risk_veto",6,"BLOCKED")):
                p=Path(tmp)/scenario
                s=create(p,scenario)
                for _ in range(count):
                    s=step(p,s)
                self.assertEqual(s["cursor"],count)
                self.assertEqual(s["status"],status)
                self.assertEqual(s["charged"]["attempts"],count)
                self.assertEqual(s,snapshot(p,s["policy"]["sha256"]))
                self.assertEqual(s["model_calls"],0)
                self.assertFalse(s["production_admission"])
                with self.assertRaises(PermissionError):
                    step(p,s)

    def test_budget_denial_prevents_launch(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=create(p,"nominal",{**DEFAULT_LIMITS,"attempts":1})
            s=step(p,s)
            with patch("quantedge.intelligence_provider_guarded.execute") as runner:
                with self.assertRaises(PermissionError):
                    step(p,s)
                runner.assert_not_called()
            self.assertEqual(s,snapshot(p,s["policy"]["sha256"]))

    def test_failure_keeps_charge_without_route_advance(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=step(p,create(p,"nominal",mode="failure"))
            self.assertEqual(s["status"],"PROVIDER_FAILED")
            self.assertEqual(s["failure"],"PROCESS_FAILED")
            self.assertEqual(s["cursor"],0)
            self.assertEqual(s["charged"]["attempts"],1)
            with self.assertRaises(PermissionError):
                step(p,s)

    def test_recovery_fences_late_result(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=create(p,"nominal")
            sha=s["policy"]["sha256"]
            _,row,pending=reserve(p,sha,0,s["head"])
            self.assertEqual(pending["status"],"STARTED")
            after=recover(p,sha,row["sha256"])
            self.assertEqual(after["failure"],"INTERRUPTED")
            self.assertEqual(after["charged"],pending["charged"])
            with self.assertRaises(PermissionError):
                finish(p,sha,row["sha256"],"PROCESS_FAILED")

    def test_concurrent_reservation(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=create(p,"nominal")
            def attempt(_):
                try:
                    reserve(p,s["policy"]["sha256"],0,s["head"])
                    return "RESERVED"
                except PermissionError:
                    return "DENIED"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["RESERVED","DENIED"])

    def test_cancellation_and_tampering(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=step(p,create(p,"nominal"),cancel=True)
            self.assertEqual(s["status"],"CANCELLED")
            self.assertEqual(s["cursor"],1)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("UPDATE provider_event SET record='{}' WHERE seq=1")
            with self.assertRaises((ValueError,KeyError)):
                snapshot(p,s["policy"]["sha256"])

    def test_completion_rollback_preserves_reservation(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=create(p,"nominal")
            sha=s["policy"]["sha256"]
            _,row,before=reserve(p,sha,0,s["head"])
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("""CREATE TRIGGER fail_outcome AFTER INSERT ON provider_event
                    BEGIN SELECT RAISE(ABORT,'fixture failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                recover(p,sha,row["sha256"])
            self.assertEqual(snapshot(p,sha),before)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("DROP TRIGGER fail_outcome")
            self.assertEqual(recover(p,sha,row["sha256"])["failure"],"INTERRUPTED")
