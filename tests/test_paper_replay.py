from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge.bulk_data import collect
from quantedge.paper_replay import run_replay
from test_market_data import fixture

def liquid(spec):
    def change(rows):
        for r in rows:
            r[5]="3000";r[7]="33000"
        return rows
    return fixture(spec,change)

class ReplayTests(unittest.TestCase):
    def test_offline_round_trip_and_reproducibility(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"data";start=date(2024,12,31);end=date(2025,1,1)
            self.assertTrue(collect("BTCUSDT","1h",start,end,root,fetch=liquid)["complete"])
            a=run_replay(root,"BTCUSDT","1h",start,end,Path(tmp)/"a.sqlite3")
            b=run_replay(root,"BTCUSDT","1h",start,end,Path(tmp)/"b.sqlite3")
            self.assertEqual(a,b)
            self.assertEqual(a["bars"],48)
            self.assertEqual(a["promotion"],"BLOCKED")
            self.assertEqual(a["real_orders"],0)
            with self.assertRaises(ValueError): run_replay(root,"BTCUSDT","1h",start,end,Path(tmp)/"a.sqlite3")
