from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from quantedge import agent_queue as q

class AgentQueueTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"queue.db";q.create(self.path)

    def test_full_nominal_and_veto_routes(self):
        for i,scenario in enumerate(("nominal","data_gap","validation_veto","risk_veto")):
            q.submit(self.path,str(i),scenario)
        result=q.drain(self.path,40)
        self.assertEqual([s["status"] for s in result["tasks"]],["COMPLETE","VETOED","VETOED","VETOED"])
        self.assertEqual([s["claims"] for s in result["tasks"]],[10,3,6,7])
        for s in result["tasks"]:
            self.assertEqual(s["cursor"],10)
            self.assertEqual(s["completed"][-1]["role"],"MONITOR")
        self.assertEqual(result["external_calls"],0)
        self.assertFalse(result["research_admission"])

    def test_claim_race_and_foreign_completion(self):
        s=q.submit(self.path,"race","nominal")
        def contender(_):
            try:return q.claim(self.path,"race",s["head"])
            except PermissionError:return None
        with ThreadPoolExecutor(max_workers=4) as p:
            outcomes=list(p.map(contender,range(4)))
        winners=[x for x in outcomes if x is not None]
        self.assertEqual(len(winners),1)
        c=winners[0]
        with self.assertRaises(PermissionError):
            q.finish(self.path,"race",c["state"]["head"],"0"*64,"INTERRUPTED")
        self.assertEqual(q.snapshot(self.path)["tasks"][0]["status"],"RUNNING")
        r=q.stop(self.path,"race",c["state"]["head"],interrupted=True)
        self.assertEqual(r["status"],"INTERRUPTED")
        with self.assertRaises(PermissionError):
            q.finish(self.path,"race",c["state"]["head"],c["token"],"INTERRUPTED")
        self.assertEqual(q.drain(self.path)["tasks"][0],r)

    def test_cancel_pending_and_inflight(self):
        a=q.submit(self.path,"a","nominal")
        b=q.submit(self.path,"b","nominal")
        c=q.claim(self.path,"b",b["head"])
        q.stop(self.path,"a",a["head"])
        q.stop(self.path,"b",c["state"]["head"])
        with self.assertRaises(PermissionError):
            q.finish(self.path,"b",c["state"]["head"],c["token"],"INTERRUPTED")
        self.assertEqual([s["status"] for s in q.drain(self.path)["tasks"]],["CANCELLED","CANCELLED"])

    def test_worker_failure_terminal_no_retry(self):
        q.submit(self.path,"bad","nominal","SUPERVISOR","failure")
        s=q.drain(self.path)["tasks"][0]
        self.assertEqual((s["status"],s["claims"],s["cursor"]),("FAILED",1,0))
        self.assertEqual(q.drain(self.path)["tasks"][0],s)

    def test_restart_resume_and_duplicate_denied(self):
        q.submit(self.path,"a","nominal")
        s=q.drain(self.path,2)["tasks"][0]
        self.assertEqual(s["cursor"],2)
        self.assertEqual(q.snapshot(self.path)["tasks"][0],s)
        with self.assertRaises(PermissionError):q.submit(self.path,"a","data_gap")
        self.assertEqual(q.drain(self.path)["tasks"][0]["status"],"COMPLETE")

    def test_tampered_receipt_rejected(self):
        s=q.submit(self.path,"a","nominal")
        q.claim(self.path,"a",s["head"])
        from contextlib import closing
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE queue_event SET receipt='{}'")
        with self.assertRaises((ValueError,KeyError)):q.snapshot(self.path)

    def test_bounded_task_vocabulary_and_capacity(self):
        for task,scenario in (("x","real"),("../x","nominal")):
            with self.assertRaises(ValueError):q.submit(self.path,task,scenario)
        for i in range(q.CAPACITY):q.submit(self.path,str(i),"nominal")
        with self.assertRaises(PermissionError):q.submit(self.path,"overflow","nominal")
        self.assertEqual(len(q.snapshot(self.path)["tasks"]),q.CAPACITY)
