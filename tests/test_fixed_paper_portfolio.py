from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from decimal import Decimal as D
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge import fixed_paper_portfolio as p
from quantedge.experiment_registry import digest
from quantedge.admission import AdmissionBlocked,require_open

class FixedPaperPortfolioTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"paper.db"
    def create(self,scenario="nominal"):
        pin=digest(p.policy(scenario).record())
        return pin,p.create(self.path,scenario,pin)
    def test_atomic_reservation_and_delayed_partial_fills(self):
        pin,_=self.create()
        r=p.drain(self.path,"nominal",pin,2)
        self.assertEqual(r["state"]["fixture_cursor"],2)
        self.assertEqual(len(r["state"]["orders"]),2)
        self.assertGreater(D(r["state"]["reservations"]["cash_reserved"]),D(900))
        self.assertEqual(r["simulated_fills"],0)
        r=p.advance(self.path,"nominal",pin,r["head"])
        self.assertEqual(r["simulated_fills"],0)
        r=p.advance(self.path,"nominal",pin,r["head"])
        self.assertEqual(r["simulated_fills"],2)
        self.assertTrue(all(o["status"]=="PARTIAL" for o in r["state"]["orders"].values()))
        r=p.advance(self.path,"nominal",pin,r["head"])
        self.assertEqual(r["status"],"COMPLETE")
        self.assertEqual(r["simulated_fills"],4)
        self.assertEqual(D(r["state"]["reservations"]["cash_reserved"]),0)
        self.assertEqual(D(r["state"]["positions"]["BTCUSDT"]["quantity"]),5)
        self.assertEqual(D(r["state"]["positions"]["ETHUSDT"]["quantity"]),8)
        self.assertEqual(D(r["state"]["cash"])+sum(D(x["basis"]) for x in r["state"]["positions"].values()),D(10000))
        self.assertEqual(r,p.snapshot(self.path,"nominal",pin))
        self.assertEqual(r["economic_evaluations"],0)
        self.assertFalse(r["actual_capital_allocated"])
    def test_aggregate_veto_rolls_back_both_legs(self):
        pin,_=self.create("aggregate_veto")
        r=p.drain(self.path,"aggregate_veto",pin,2)
        self.assertEqual(r["state"]["orders"],{})
        self.assertEqual(D(r["state"]["reservations"]["cash_reserved"]),0)
        self.assertEqual(p.drain(self.path,"aggregate_veto",pin)["simulated_fills"],0)
    def test_concentration_veto_rolls_back_both_legs(self):
        pin,_=self.create("concentration_veto")
        r=p.drain(self.path,"concentration_veto",pin)
        self.assertEqual(r["state"]["orders"],{})
        self.assertEqual(r["simulated_fills"],0)
    def test_restart_and_repeat(self):
        pin,_=self.create();p.drain(self.path,"nominal",pin,2)
        a=p.drain(self.path,"nominal",pin)
        other=self.path.with_name("repeat.db");p.create(other,"nominal",pin)
        self.assertEqual(a,p.drain(other,"nominal",pin))
    def test_stale_concurrent_head(self):
        pin,r=self.create()
        def try_once(_):
            try:p.advance(self.path,"nominal",pin,r["head"]);return True
            except (ValueError,PermissionError):return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(try_once,range(4))),1)
        self.assertEqual(p.snapshot(self.path,"nominal",pin)["events"],1)
    def test_policy_and_command_denials(self):
        pin,r=self.create()
        with self.assertRaises(ValueError):p.snapshot(self.path,"nominal","0"*64)
        with self.assertRaises(ValueError):p.FixedPolicy(aggregate=D(".05"))
        with self.assertRaises(ValueError):p.FixedPolicy(mode="LIVE")
        j=p.existing(self.path,"nominal",pin);j.read_only=False
        with self.assertRaises(ValueError):j.apply("other",{"type":"suspend"})
        self.assertEqual(r,p.snapshot(self.path,"nominal",pin))
        with self.assertRaises(AdmissionBlocked):require_open()
    def test_tampered_receipt_denied(self):
        pin,r=self.create();p.advance(self.path,"nominal",pin,r["head"])
        j=p.existing(self.path,"nominal",pin);j.read_only=False
        with closing(j.connect()) as db,db:
            db.execute("UPDATE paper_event SET result='{}'")
        with self.assertRaises(ValueError):p.snapshot(self.path,"nominal",pin)
    def test_exclusive_create_and_terminal_fence(self):
        pin,_=self.create()
        with self.assertRaises(FileExistsError):p.create(self.path,"nominal",pin)
        r=p.drain(self.path,"nominal",pin)
        with self.assertRaises(PermissionError):p.advance(self.path,"nominal",pin,r["head"])
