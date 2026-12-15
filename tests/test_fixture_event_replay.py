from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from quantedge import fixture_event_replay as r
from quantedge.admission import require_open,AdmissionBlocked

class FixtureEventReplayTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.path=self.root/"replay.db"

    def create(self,scenario="nominal"):
        pin=r.specification(scenario)["sha256"]
        return pin,r.create(self.path,scenario,pin)

    def test_contract_exact_pin_and_resealed_change(self):
        spec=r.specification("nominal");pin=spec["sha256"]
        self.assertEqual(r.check_spec(spec,pin),spec)
        changed=r.seal(dict({k:v for k,v in spec.items() if k!="sha256"},delay_hours=0))
        with self.assertRaises(ValueError):r.check_spec(changed,changed["sha256"])
        with self.assertRaises(ValueError):r.create(self.path,"nominal","0"*64)
        self.assertFalse(self.path.exists())

    def test_nominal_event_order_and_delay(self):
        pin,_=self.create();s=r.drain(self.path,pin)
        self.assertEqual((s["status"],s["observations_received"],s["decisions"]),("COMPLETE",26,4))
        self.assertEqual((s["notices_scheduled"],s["notices_delivered"]),(4,4))
        schedules=[x["result"]["notice"] for x in s["receipts"] if x["result"]["status"]=="NOTICE_SCHEDULED"]
        delivered=[x for x in s["receipts"] if x["result"]["status"]=="NOTICE_DELIVERED"]
        self.assertEqual([x["decision_hour"] for x in schedules],[2,3,8,12])
        self.assertEqual([x["event"]["hour"] for x in delivered],[3,4,9,13])
        self.assertEqual([x["result"]["notice"] for x in delivered],schedules)
        for hour in (2,3,8,12):
            kinds=[x["event"]["kind"] for x in s["receipts"] if x["event"]["hour"]==hour]
            self.assertEqual(kinds[-2:],["BOUNDARY","DECISION"])
            self.assertTrue(all(k=="OBSERVATION" for k in kinds[:-2]))
        self.assertFalse(s["reference_candidate_executed"] if "reference_candidate_executed" in s else s["contract"]["reference_candidate_executed"])
        self.assertEqual(s["economic_evaluations"],0)
        self.assertEqual(s["fills_created"],0)
        with self.assertRaises(AdmissionBlocked):require_open()

    def test_late_observation_halts_no_retry(self):
        pin,_=self.create("missing_input");s=r.drain(self.path,pin)
        self.assertEqual(s["status"],"HALTED")
        self.assertEqual(s["reason"],"MISSING_OR_WARMUP_FEATURE")
        self.assertEqual((s["decisions"],s["notices_scheduled"],s["notices_delivered"]),(2,1,1))
        self.assertEqual(s["receipts"][-1]["event"]["hour"],5)
        self.assertTrue(all(f["status"]=="MISSING_OBSERVATION" for f in s["receipts"][-1]["result"]["features"]))
        self.assertEqual(r.drain(self.path,pin),s)
        with self.assertRaises(PermissionError):r.advance(self.path,pin,s["head"])

    def test_restart_and_deterministic_reproduction(self):
        pin,_=self.create();partial=r.drain(self.path,pin,8)
        self.assertEqual(r.snapshot(self.path,pin),partial)
        s=r.drain(self.path,pin)
        other=self.root/"other.db";r.create(other,"nominal",pin)
        self.assertEqual(r.drain(other,pin),s)

    def test_competing_advances_one_winner(self):
        pin,s=self.create()
        def advance(_):
            try:r.advance(self.path,pin,s["head"]);return True
            except PermissionError:return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(advance,range(4))),1)
        self.assertEqual(r.snapshot(self.path,pin)["cursor"],1)

    def test_cancel_pending_notice_fences_delivery(self):
        pin,s=self.create()
        while s["pending_notice"] is None:s=r.advance(self.path,pin,s["head"])
        stopped=r.advance(self.path,pin,s["head"],cancel=True)
        self.assertEqual(stopped["status"],"CANCELLED")
        self.assertEqual(stopped["receipts"][-1]["result"]["abandoned_notice"],s["pending_notice"])
        self.assertEqual(stopped["notices_delivered"],0)
        self.assertIsNone(stopped["pending_notice"])
        with self.assertRaises(PermissionError):r.advance(self.path,pin,s["head"])

    def test_tampered_event_fails_closed(self):
        pin,s=self.create();r.advance(self.path,pin,s["head"])
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE replay_event SET receipt='{}'")
        with self.assertRaises(ValueError):r.snapshot(self.path,pin)

    def test_exclusive_creation_and_wrong_pin(self):
        pin,s=self.create()
        with self.assertRaises(FileExistsError):r.create(self.path,"nominal",pin)
        with self.assertRaises(ValueError):r.snapshot(self.path,"0"*64)
        self.assertEqual(r.snapshot(self.path,pin),s)

    def test_bounds_and_unknown_scenario(self):
        with self.assertRaises(ValueError):r.specification("real-market")
        pin,_=self.create()
        for limit in (0,65,True):
            with self.assertRaises(ValueError):r.drain(self.path,pin,limit)
