from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge import paper_risk_gateway as g,agent_queue as q,agent_memory as m,agent_collaboration as c
from quantedge.experiment_registry import digest
from quantedge.admission import require_open,AdmissionBlocked

class GatewayTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.source=self.root/"agents.db";self.path=self.root/"paper.db"
        q.create(self.source)
    def prepare(self,scenario="nominal",review=True,recommendation="DESIGN_COMPLETE_ONLY"):
        q.submit(self.source,g.TASK,scenario,routing_policy="split-v1")
        state=q.run_parallel(self.source,10,2)["queue"]["tasks"][0]
        m.refresh(self.source);c.refresh(self.source)
        if review:c.review(self.source,g.TASK,state["head"],recommendation)
        return state["head"]
    def ready(self):
        head=self.prepare();e=g.source(self.source,"nominal",head)
        pin=digest(g.policy_record(e));args=(self.path,self.source,"nominal",head,pin)
        return args,g.create(*args)
    def test_verified_source_and_lifecycle(self):
        args,_=self.ready()
        s=g.drain(*args,limit=2)
        self.assertEqual(len(s["lifecycle"]),2)
        self.assertEqual(s["simulated_fills"],0)
        s=g.drain(*args)
        self.assertEqual(s["status"],"COMPLETE")
        self.assertEqual(s["simulated_fills"],4)
        for symbol in ("BTCUSDT","ETHUSDT"):
            self.assertEqual([e["status"] for e in s["lifecycle"] if e["symbol"]==symbol],
                             ["ACCEPTED","PARTIAL","FILLED"])
        self.assertEqual(len(s["source_evidence"]["required_role_evidence"]),5)
        self.assertEqual(s,g.snapshot(*args))
        self.assertEqual(s["economic_evaluations"],0)
        self.assertFalse(s["actual_capital_allocated"])
        with self.assertRaises(AdmissionBlocked):require_open()
    def test_risk_veto_no_portfolio_created(self):
        head=self.prepare("risk_veto")
        e=g.source(self.source,"risk_veto",head)
        self.assertEqual(e["paper_gate"],"DENY")
        with self.assertRaises(PermissionError):g.create(self.path,self.source,"risk_veto",head,"0"*64)
        self.assertFalse(self.path.exists())
    def test_no_review_no_gate(self):
        head=self.prepare(review=False)
        with self.assertRaises(PermissionError):g.source(self.source,"nominal",head)
    def test_stop_recommendation_blocks_nominal(self):
        head=self.prepare(recommendation="STOP_DESIGN")
        self.assertEqual(g.source(self.source,"nominal",head)["paper_gate"],"DENY")
    def test_wrong_head_scenario_pin(self):
        head=self.prepare()
        for scenario,h in (("nominal","0"*64),("risk_veto",head)):
            with self.assertRaises(PermissionError):g.source(self.source,scenario,h)
        with self.assertRaises(ValueError):g.create(self.path,self.source,"nominal",head,"0"*64)
    def test_source_tamper_blocks_next_transition(self):
        args,s=self.ready()
        with closing(q.connect(self.source)) as db,db:
            db.execute("UPDATE collaboration_review SET record='{}'")
        with self.assertRaises((ValueError,KeyError)):g.advance(*args,s["head"])
        # Inspect original journal directly with original verified policy to
        # establish no transition occurred, not to bypass gateway for writes.
        import sqlite3,json
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM paper_event").fetchone()[0],0)
    def test_concurrent_transition_one_winner(self):
        args,s=self.ready()
        def attempt(_):
            try:g.advance(*args,s["head"]);return True
            except (ValueError,PermissionError):return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt,range(4))),1)
        self.assertEqual(g.snapshot(*args)["events"],1)
    def test_terminal_fence(self):
        args,_=self.ready();s=g.drain(*args)
        with self.assertRaises(PermissionError):g.advance(*args,s["head"])
