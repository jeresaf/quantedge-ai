from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantedge.intelligence_provider_guarded import create,advance,snapshot,record_notice

def step(path,state):
    return advance(path,state["policy"]["sha256"],state["cursor"],state["head"])

def blocked(path,scenario):
    state=create(path,scenario)
    for _ in range(10):
        if state["status"]!="PENDING":
            break
        state=step(path,state)
    if state["status"]!="BLOCKED":
        raise AssertionError("expected blocked state")
    return state

def acknowledge(path,state,requirement=None):
    if requirement is None:
        requirement=state["guarded"]["next_requirement"]["sha256"]
    return record_notice(path,state["policy"]["sha256"],state["cursor"],state["head"],requirement)

class IntegratedEscalationTests(unittest.TestCase):
    def test_all_blocked_routes_preserve_authority_and_charge(self):
        with TemporaryDirectory() as tmp:
            for scenario,count in (("data_gap",1),("validation_veto",2),("risk_veto",1)):
                p=Path(tmp)/scenario
                before=blocked(p,scenario)
                s=before
                with patch("quantedge.intelligence_provider_guarded.execute") as runner:
                    for _ in range(count):
                        s=acknowledge(p,s)
                    runner.assert_not_called()
                self.assertEqual(s["guarded"]["notice_cursor"],count)
                self.assertEqual(s["guarded"]["outstanding_reviews"],count)
                self.assertEqual(s["guarded"]["latest"],before["guarded"]["latest"])
                self.assertEqual(s["charged"],before["charged"])
                self.assertEqual(s["cursor"],before["cursor"])
                self.assertEqual(s["status"],"BLOCKED")
                self.assertFalse(s["guarded"]["independent_review_verified"])
                self.assertFalse(s["guarded"]["override_authorized"])
                self.assertFalse(s["research_admission"])
                self.assertFalse(s["production_admission"])
                self.assertEqual(snapshot(p,s["policy"]["sha256"]),s)
                with self.assertRaises(PermissionError):
                    step(p,s)
                with self.assertRaises(PermissionError):
                    acknowledge(p,s,before["guarded"]["next_requirement"]["sha256"])

    def test_wrong_requirement_and_stale_state(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=blocked(p,"validation_veto")
            wrong=s["guarded"]["latest"]["consensus"]["requirements"][1]["sha256"]
            with self.assertRaises(PermissionError):
                acknowledge(p,s,wrong)
            self.assertEqual(snapshot(p,s["policy"]["sha256"]),s)
            after=acknowledge(p,s)
            with self.assertRaises(PermissionError):
                acknowledge(p,s)
            self.assertEqual(snapshot(p,s["policy"]["sha256"]),after)

    def test_pending_cancelled_and_failed_cannot_escalate(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name,mode in (("pending","normal"),("cancelled","normal"),("failed","failure")):
                p=root/name
                s=create(p,"nominal",mode=mode)
                if name=="cancelled":
                    s=advance(p,s["policy"]["sha256"],s["cursor"],s["head"],cancel=True)
                if name=="failed":
                    s=step(p,s)
                with self.assertRaises(PermissionError):
                    acknowledge(p,s,"0"*64)

    def test_concurrent_notice_only_one_commits(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=blocked(p,"data_gap")
            def attempt(_):
                try:
                    acknowledge(p,s)
                    return "COMMITTED"
                except PermissionError:
                    return "DENIED"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["COMMITTED","DENIED"])
            self.assertEqual(snapshot(p,s["policy"]["sha256"])["guarded"]["notice_cursor"],1)

    def test_rollback_and_tamper(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture"
            s=blocked(p,"data_gap")
            sha=s["policy"]["sha256"]
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("CREATE TRIGGER fail_notice AFTER INSERT ON provider_event BEGIN SELECT RAISE(ABORT,'injected'); END")
            with self.assertRaises(sqlite3.IntegrityError):
                acknowledge(p,s)
            self.assertEqual(snapshot(p,sha),s)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("DROP TRIGGER fail_notice")
            s=acknowledge(p,s)
            with closing(sqlite3.connect(p)) as db,db:
                db.execute("UPDATE provider_event SET record=replace(record, 'LOCAL_ESCALATION_NOTICE_RECORDED', 'REVIEW_APPROVED') WHERE seq=?",(len(s["events"]),))
            with self.assertRaises(ValueError):
                snapshot(p,sha)
