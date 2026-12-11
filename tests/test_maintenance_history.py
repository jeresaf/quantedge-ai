from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
from quantedge.maintenance_history import History, health, require_space, DEFAULT_FREE_BYTES, PER_DAY_RESERVE
from quantedge.market_maintenance import run
from quantedge.supervisor_lock import ownership

class HistoryTests(unittest.TestCase):
    day = date(2024,12,31)

    def test_abandoned_cycle_recovery_and_capacity(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            with ownership(root):
                h=History(root)
                cid=h.start("BTCUSDT","1h",self.day,self.day)
                self.assertEqual(health(root)["latest"]["outcome"],"RUNNING")
            with ownership(root):
                h=History(root)
                h.recover()
                self.assertEqual(health(root)["latest"]["outcome"],"INTERRUPTED")
                with self.assertRaises(RuntimeError):
                    h.finish(cid,"COMPLETE",{})
                cid=h.start("BTCUSDT","1h",self.day,self.day)
                h.finish(cid,"COMPLETE",{"ACQUIRED":1})
                self.assertEqual(health(root)["latest"]["acquired"],1)
                with patch("quantedge.maintenance_history.MAX_CYCLES",2):
                    with self.assertRaises(RuntimeError):
                        h.start("BTCUSDT","1h",self.day,self.day)
            self.assertEqual(health(root)["counts"],{"INTERRUPTED":1,"COMPLETE":1})

    def test_space_guard(self):
        threshold=DEFAULT_FREE_BYTES+PER_DAY_RESERVE
        with patch("quantedge.maintenance_history.shutil.disk_usage") as usage:
            usage.return_value.free=threshold-1
            with self.assertRaises(OSError):
                require_space(".",1)
            usage.return_value.free=threshold
            require_space(".",1)
            for minimum in (0,True,1024**4+1):
                with self.assertRaises(ValueError):
                    require_space(".",1,minimum)

    def test_low_space_records_error_before_fetch(self):
        with TemporaryDirectory() as tmp:
            def forbidden(*args):
                self.fail("storage failure must prevent acquisition")
            with patch("quantedge.maintenance_history.shutil.disk_usage") as usage:
                usage.return_value.free=0
                with self.assertRaises(OSError):
                    run("BTCUSDT","1h",self.day,tmp,lookback=1,lag=1,
                        today=lambda:date(2025,1,1),collector=forbidden)
            self.assertEqual(health(tmp)["latest"]["outcome"],"ERROR")

    def test_incomplete_cycle_history(self):
        with TemporaryDirectory() as tmp:
            def incomplete(*args):
                return {"complete":False,"days":[{"status":"FAILED"}]}
            with patch("quantedge.maintenance_history.shutil.disk_usage") as usage:
                usage.return_value.free=1024**3
                report=run("BTCUSDT","1h",self.day,tmp,lookback=1,lag=1,
                           today=lambda:date(2025,1,1),collector=incomplete)
            self.assertFalse(report["complete"])
            row=health(tmp)["latest"]
            self.assertEqual((row["outcome"],row["failed"]),("INCOMPLETE",1))

    def test_symlink_journal_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"maintenance.sqlite3").symlink_to(root/"missing")
            with self.assertRaises(ValueError):
                History(root)
