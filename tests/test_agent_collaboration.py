from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from quantedge import agent_queue as q,agent_memory as m,agent_collaboration as c

class CollaborationTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"queue.db";q.create(self.path)

    def sync(self):
        m.refresh(self.path);return c.refresh(self.path)

    def task(self,name,scenario):
        q.submit(self.path,name,scenario)
        q.run_parallel(self.path,10,2)
        self.sync()
        return next(t for t in q.snapshot(self.path)["tasks"] if t["task"]==name)

    def test_dependency_message_and_ordered_acknowledgments(self):
        self.task("a","nominal")
        messages=c.inbox(self.path,"a","MONITOR")["messages"]
        self.assertEqual(len(messages),9)
        self.assertEqual([m["source_seq"] for m in messages],sorted(m["source_seq"] for m in messages))
        with self.assertRaises(PermissionError):c.acknowledge(self.path,"a","MONITOR",messages[1]["sha256"])
        with self.assertRaises(PermissionError):c.acknowledge(self.path,"a","RESEARCH",messages[0]["sha256"])
        for msg in messages:c.acknowledge(self.path,"a","MONITOR",msg["sha256"])
        self.assertTrue(all(x["acknowledged"] for x in c.inbox(self.path,"a","MONITOR")["messages"]))
        with self.assertRaises(PermissionError):c.acknowledge(self.path,"a","MONITOR",messages[-1]["sha256"])
        self.assertEqual(c.refresh(self.path)["added"],0)
        self.assertEqual(len(c.inbox(self.path,"a","VALIDATION")["messages"]),1)

    def test_incremental_delivery_and_stale_index(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);self.sync()
        msg=c.inbox(self.path,"a","MONITOR")["messages"][0]
        c.acknowledge(self.path,"a","MONITOR",msg["sha256"])
        q.run_parallel(self.path,1,1)
        with self.assertRaises(PermissionError):c.inbox(self.path,"a","MONITOR")
        m.refresh(self.path)
        with self.assertRaisesRegex(PermissionError,"mailbox stale"):c.inbox(self.path,"a","MONITOR")
        c.refresh(self.path)
        items=c.inbox(self.path,"a","MONITOR")["messages"]
        self.assertEqual([x["acknowledged"] for x in items],[True,False])

    def test_duplicate_delivery_race(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);self.sync()
        msg=c.inbox(self.path,"a","MONITOR")["messages"][0]
        def attempt(_):
            try:c.acknowledge(self.path,"a","MONITOR",msg["sha256"]);return True
            except PermissionError:return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt,range(4))),1)

    def test_veto_dominates_recommendation_and_no_feedback_execution(self):
        t=self.task("veto","risk_veto")
        self.assertEqual(c.inbox(self.path,"veto","PORTFOLIO")["messages"],[])
        r=c.review(self.path,"veto",t["head"],"DESIGN_COMPLETE_ONLY")
        self.assertTrue(r["disagreement"])
        self.assertEqual(r["decision"],"STOP_DESIGN")
        self.assertEqual(r["veto_evidence"][0]["role"],"RISK")
        self.assertEqual(r["followup"],"REVIEW_FIXTURE_WORK_LIMIT")
        self.assertEqual(r["followup_status"],"PROPOSED_NOT_APPLIED")
        self.assertFalse(r["strategy_modified"])
        self.assertEqual(q.snapshot(self.path)["tasks"],[t])
        self.assertEqual(c.feedback(self.path)["reviews"],[r])
        with self.assertRaises(PermissionError):c.review(self.path,"veto",t["head"],"STOP_DESIGN")

    def test_nominal_review_never_authorizes_execution(self):
        t=self.task("a","nominal")
        with self.assertRaises(PermissionError):c.review(self.path,"a","0"*64,"DESIGN_COMPLETE_ONLY")
        r=c.review(self.path,"a",t["head"],"DESIGN_COMPLETE_ONLY")
        self.assertEqual(r["decision"],"DESIGN_COMPLETE_ONLY")
        self.assertFalse(r["disagreement"])
        self.assertFalse(r["execution_authorized"])
        self.assertFalse(r["research_admission"])
        self.assertEqual(r["new_attempts_authorized"],0)

    def test_pending_and_failed_tasks(self):
        t=q.submit(self.path,"bad","nominal","SUPERVISOR","failure");self.sync()
        with self.assertRaises(PermissionError):c.review(self.path,"bad",t["head"],"STOP_DESIGN")
        q.run_parallel(self.path,1,1);self.sync()
        s=q.snapshot(self.path)["tasks"][0]
        r=c.review(self.path,"bad",s["head"],"DESIGN_COMPLETE_ONLY")
        self.assertTrue(r["disagreement"])
        self.assertEqual(r["followup"],"INVESTIGATE_WORKER_FAILURE")
        self.assertEqual(r["evidence_sha256"],[])

    def test_message_tamper_detected(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);self.sync()
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE collaboration_message SET record='{}'")
        with self.assertRaisesRegex(ValueError,"mailbox source mismatch"):c.refresh(self.path)

    def test_acknowledgment_tamper_detected(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);self.sync()
        msg=c.inbox(self.path,"a","MONITOR")["messages"][0]
        c.acknowledge(self.path,"a","MONITOR",msg["sha256"])
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE collaboration_ack SET record='{}'")
        with self.assertRaisesRegex(ValueError,"acknowledgment order"):c.inbox(self.path,"a","MONITOR")

    def test_review_tamper_detected(self):
        t=self.task("a","data_gap");c.review(self.path,"a",t["head"],"STOP_DESIGN")
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE collaboration_review SET record='{}'")
        with self.assertRaises((ValueError,KeyError)):c.feedback(self.path)
