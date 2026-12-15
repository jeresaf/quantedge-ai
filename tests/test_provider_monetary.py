import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

from quantedge.provider_monetary import (price,policy,qualification,create,reserve,finish,snapshot,
                                         fabricated_invoice,TASKS)
from quantedge.intelligence_checkpoint import connect

class MonetaryFixtureTests(unittest.TestCase):
    def test_price_rounding_and_zero_authority(self):
        self.assertEqual(price(1,1,0),14)
        self.assertEqual(price(2000,1000,998),15000)
        self.assertEqual(price(0,0,0),0)
        for invalid in (True,-1,1.5):
            with self.assertRaises(ValueError):
                price(invalid,0,0)
        p=policy()
        self.assertEqual(p["actual_spend_ceiling"],0)
        self.assertEqual(p["actual_calls_ceiling"],0)
        self.assertIsNone(p["approved_provider"])
        self.assertFalse(p["authenticated_identity_verified"])

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["cases"]),13)
        self.assertEqual(sum(x["status"]=="DENIED_NO_MUTATION" for x in r["cases"]),10)
        self.assertEqual(r["race"],dict(contenders=4,winners=2,denied=2))
        self.assertEqual(r["discrepancy_over_cap_micros"],10000)

    def test_scope_binding(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"a"; q=Path(tmp)/"b"
            a=create(p,"test")["sha256"]; b=create(q,"other")["sha256"]
            x=reserve(p,a,TASKS[0]); y=reserve(q,b,TASKS[0])
            self.assertNotEqual(x["sha256"],y["sha256"])
            inv=fabricated_invoice(x,1,1,0,price(1,1,0))
            before=snapshot(q,b)
            with self.assertRaises(PermissionError):
                finish(q,b,TASKS[0],y["sha256"],inv)
            self.assertEqual(snapshot(q,b),before)
            with self.assertRaises(ValueError):
                snapshot(q,a)

    def test_freeze_and_reconcile_existing(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"a"; sha=create(p,"test")["sha256"]
            a=reserve(p,sha,TASKS[0]); b=reserve(p,sha,TASKS[1])
            finish(p,sha,TASKS[0],a["sha256"])
            inv=fabricated_invoice(b,1,1,0,price(1,1,0))
            finish(p,sha,TASKS[1],b["sha256"],inv)
            s=snapshot(p,sha)
            self.assertTrue(s["frozen"])
            self.assertEqual(s["encumbered_micros"],30000)
            self.assertEqual(s["observed_invoice_micros"],14)
            with self.assertRaises(PermissionError):
                finish(p,sha,TASKS[0],a["sha256"],inv)

    def test_corruption_and_exclusive_create(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"a"; sha=create(p,"test")["sha256"]
            reserve(p,sha,TASKS[0])
            before=snapshot(p,sha)
            with self.assertRaises(FileExistsError):
                create(p,"test")
            self.assertEqual(snapshot(p,sha),before)
            with closing(connect(p)) as db,db:
                db.execute("UPDATE monetary_events SET receipt=receipt || ' '")
            with self.assertRaises(ValueError):
                snapshot(p,sha)

    def test_underreported_charge_is_frozen(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"a"; sha=create(p,"test")["sha256"]
            a=reserve(p,sha,TASKS[0])
            inv=fabricated_invoice(a,2000,1000,998,0)
            row=finish(p,sha,TASKS[0],a["sha256"],inv)
            self.assertEqual(row["status"],"DISCREPANCY")
            self.assertEqual(row["recomputed_micros"],15000)
            s=snapshot(p,sha)
            self.assertTrue(s["frozen"])
            self.assertEqual(s["encumbered_micros"],15000)
