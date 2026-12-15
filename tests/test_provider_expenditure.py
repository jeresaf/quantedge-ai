import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from quantedge.provider_expenditure import create,reserve,finish,snapshot,qualification,policy
from quantedge.intelligence_checkpoint import connect

class ProviderExpenditureTests(unittest.TestCase):
    def test_policy(self):
        p=policy()
        self.assertEqual(p["actual_calls_ceiling"],0)
        self.assertEqual(p["actual_spend_ceiling"],0)
        self.assertEqual(p["limits"]["attempts"],2)

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["serial_cases"]),7)
        self.assertEqual((r["serial_reservations"],r["serial_reconciled"],r["serial_uncertain"]),(2,1,1))
        self.assertEqual((r["race_winners"],r["race_denied"]),(6,6))
        self.assertEqual(r["actual_api_spend"],0)

    def test_rollback_and_reopen(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"budget.db"
            create(p)
            a=reserve(p,0)
            before=snapshot(p)
            with self.assertRaises(ValueError):
                finish(p,0,a["sha256"],"UNCERTAIN_CHARGE",10)
            self.assertEqual(snapshot(p),before)
            finish(p,0,a["sha256"],"UNCERTAIN_CHARGE")
            self.assertEqual(snapshot(p)["charged"],before["charged"])
            with self.assertRaises(PermissionError):
                reserve(p,0)

    def test_corrupt_receipt_denied(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"budget.db"
            create(p)
            reserve(p,0)
            with closing(connect(p)) as db,db:
                db.execute("UPDATE events SET event=event || ' '")
            with self.assertRaises(ValueError):
                snapshot(p)

    def test_exclusive_creation(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"budget.db"
            create(p)
            reserve(p,1)
            before=snapshot(p)
            with self.assertRaises(FileExistsError):
                create(p)
            self.assertEqual(snapshot(p),before)
