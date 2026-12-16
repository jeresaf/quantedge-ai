from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import unittest
from quantedge import paper_shutdown_recovery as s,agent_queue as q,agent_memory as m,agent_collaboration as c
from quantedge.experiment_registry import digest

class ShutdownRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.source=Path(tmp.name)/"agents.db";q.create(cls.source)
        q.submit(cls.source,"paper-gate","nominal",routing_policy="split-v1")
        cls.head=q.run_parallel(cls.source,10,2)["queue"]["tasks"][0]["head"]
        m.refresh(cls.source);c.refresh(cls.source)
        c.review(cls.source,"paper-gate",cls.head,"DESIGN_COMPLETE_ONLY")
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.path=self.root/"portfolio.db"
    def create(self,case):
        pin=digest(s.policy(self.source,self.head,case).record())
        args=(self.path,self.source,self.head,case,pin)
        return args,s.create(*args)
    def test_manual_stop_cancels_partial_remainders(self):
        args,_=self.create("manual")
        r=s.drain(*args,limit=4)
        self.assertEqual(r["accounting"]["simulated_fills"],2)
        stopped=s.advance(*args,r["head"],stop=True)
        self.assertEqual(stopped["status"],"HALTED")
        self.assertEqual(stopped["state"]["shutdown_reason"],"OPERATOR_EMERGENCY_STOP")
        self.assertTrue(all(o["status"]=="CANCELED" for o in stopped["state"]["orders"].values()))
        self.assertEqual(stopped["fills"],r["fills"])
        self.assertEqual(stopped["accounting"],r["accounting"])
        self.assertEqual(s.drain(*args),stopped)
        with self.assertRaises(PermissionError):s.advance(*args,stopped["head"])
    def test_daily_loss_stops_before_pending_fills(self):
        args,_=self.create("daily");r=s.drain(*args)
        self.assertEqual(r["state"]["shutdown_reason"],"DAILY_LOSS")
        self.assertTrue(r["state"]["daily_blocked"])
        self.assertFalse(r["state"]["weekly_blocked"])
        self.assertEqual(r["accounting"]["simulated_fills"],2)
        self.assertTrue(all(o["status"]=="CANCELED" for o in r["state"]["orders"].values()))
    def test_weekly_loss_and_permanent_latch(self):
        args,_=self.create("weekly");r=s.drain(*args)
        self.assertEqual(r["state"]["shutdown_reason"],"WEEKLY_LOSS")
        self.assertTrue(r["state"]["weekly_blocked"])
        self.assertTrue(r["state"]["suspended"])
        self.assertEqual(r["accounting"]["simulated_fills"],4)
        self.assertFalse(r["actual_capital_allocated"])
    def test_drawdown_after_peak(self):
        args,_=self.create("drawdown");r=s.drain(*args)
        self.assertEqual(r["state"]["shutdown_reason"],"MAX_DRAWDOWN")
        self.assertTrue(r["state"]["suspended"])
        self.assertEqual(r["accounting"]["simulated_fills"],4)
        self.assertEqual(r["economic_evaluations"],0)
    def test_recover_halted_preserves_latch(self):
        args,_=self.create("daily");r=s.drain(*args)
        dst=self.root/"restored.db"
        restored=s.recover(args[0],dst,*args[1:],r["head"])
        self.assertEqual(restored,r)
        with self.assertRaises(PermissionError):s.advance(dst,*args[1:],r["head"])
        with self.assertRaises(FileExistsError):s.recover(args[0],dst,*args[1:],r["head"])
    def test_recover_partial_resume_same_result(self):
        args,_=self.create("weekly");r=s.drain(*args,limit=4)
        dst=self.root/"restored.db"
        self.assertEqual(s.recover(args[0],dst,*args[1:],r["head"]),r)
        self.assertEqual(s.drain(dst,*args[1:]),s.drain(*args))
    def test_stale_recovery_and_tamper_denied(self):
        args,_=self.create("manual");r=s.drain(*args,limit=2)
        dst=self.root/"restored.db"
        with self.assertRaises(PermissionError):s.recover(args[0],dst,*args[1:],"0"*64)
        self.assertFalse(dst.exists())
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE paper_event SET result='{}' WHERE seq=1")
        with self.assertRaises(ValueError):s.recover(args[0],dst,*args[1:],r["head"])
        self.assertFalse(dst.exists())
    def test_stop_race_one_winner(self):
        args,r=self.create("manual")
        def attempt(_):
            try:s.advance(*args,r["head"],stop=True);return True
            except (ValueError,PermissionError):return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt,range(4))),1)
        self.assertEqual(s.snapshot(*args)["events"],1)
    def test_wrong_policy_and_unapproved_case(self):
        args,r=self.create("manual")
        with self.assertRaises(ValueError):s.snapshot(*args[:-1],"0"*64)
        with self.assertRaises(ValueError):s.policy(self.source,self.head,"live")
        self.assertEqual(s.snapshot(*args),r)
