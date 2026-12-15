from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from quantedge import agent_queue as q,agent_memory as m

class SchedulingMemoryTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"queue.db";q.create(self.path)

    def test_fair_selection_survives_reopen(self):
        for task in ("c","a","b"):q.submit(self.path,task,"nominal")
        for expected in ("a","b","c","a","b","c"):
            c=q.claim_next(self.path)
            self.assertEqual(c["state"]["task"],expected)
            q.execute_claim(self.path,c)
        self.assertEqual([s["cursor"] for s in q.snapshot(self.path)["tasks"]],[2,2,2])

    def test_global_claim_cap_across_competing_schedulers(self):
        for i in range(6):q.submit(self.path,str(i),"nominal")
        with ThreadPoolExecutor(max_workers=6) as pool:
            results=list(pool.map(lambda _:q.claim_next(self.path),range(6)))
        winners=[c for c in results if c is not None]
        self.assertEqual(len(winners),4)
        pending=next(t for t in q.snapshot(self.path)["tasks"] if t["status"]=="QUEUED")
        with self.assertRaises(PermissionError):q.claim(self.path,pending["task"],pending["head"])
        for c in winners:q.stop(self.path,c["state"]["task"],c["state"]["head"],interrupted=True)
        self.assertEqual(q.run_parallel(self.path,2,2)["steps_dispatched"],2)

    def test_parallel_queue_and_memory_provenance(self):
        q.submit(self.path,"a","nominal");q.submit(self.path,"b","data_gap")
        r=q.run_parallel(self.path,20,2)
        self.assertEqual(r["steps_dispatched"],20)
        self.assertEqual(r["peak_wave_claims"],2)
        self.assertEqual([t["status"] for t in r["queue"]["tasks"]],["COMPLETE","VETOED"])
        self.assertEqual(m.refresh(self.path)["added"],13)
        self.assertEqual(m.refresh(self.path)["added"],0)
        report=m.query(self.path)
        self.assertEqual(report["count"],13)
        veto=m.query(self.path,task="b",role="MARKET_INTELLIGENCE")["records"][0]
        self.assertEqual(veto["route_status"],"FIXTURE_VETO")
        self.assertFalse(veto["product"]["complete"])
        self.assertFalse(veto["execution_authorized"])
        self.assertEqual(m.query(self.path,task="b",role="STRATEGY")["count"],0)
        self.assertFalse(report["research_admission"])

    def test_stale_index_requires_refresh(self):
        q.submit(self.path,"a","nominal")
        q.run_parallel(self.path,1,1);m.refresh(self.path)
        q.run_parallel(self.path,1,1)
        with self.assertRaisesRegex(PermissionError,"stale"):m.query(self.path)
        self.assertEqual(m.refresh(self.path)["added"],1)
        self.assertEqual(m.query(self.path)["count"],2)

    def test_memory_tampering_not_repaired(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);m.refresh(self.path)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE agent_memory SET record='{}'")
        with self.assertRaisesRegex(ValueError,"source mismatch"):m.refresh(self.path)
        with self.assertRaisesRegex(ValueError,"source mismatch"):m.query(self.path)

    def test_source_tampering_blocks_memory(self):
        q.submit(self.path,"a","nominal");q.run_parallel(self.path,1,1);m.refresh(self.path)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE queue_event SET receipt='{}' WHERE seq=1")
        with self.assertRaises((ValueError,KeyError)):m.query(self.path)

    def test_failed_and_cancelled_steps_not_materialized(self):
        q.submit(self.path,"a","nominal","SUPERVISOR","failure")
        b=q.submit(self.path,"b","nominal");q.stop(self.path,"b",b["head"])
        q.run_parallel(self.path,3,2)
        self.assertEqual(m.refresh(self.path)["records"],0)

    def test_worker_limits(self):
        for limit,workers in ((0,1),(321,1),(1,0),(1,5),(True,1)):
            with self.assertRaises(ValueError):q.run_parallel(self.path,limit,workers)
