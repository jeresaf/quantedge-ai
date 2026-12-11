from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from urllib.error import HTTPError
import unittest
from unittest.mock import patch
from quantedge.admission import AdmissionBlocked
from quantedge.bulk_data import _collect_owned
from quantedge.market_maintenance import bounds, run
from test_market_data import fixture

class MaintenanceTests(unittest.TestCase):
    floor=date(2024,12,30)
    today=date(2025,1,3)

    def execute(self,root,fetch,**kwargs):
        def collector(*args):
            return _collect_owned(*args,fetch=fetch,sleep=lambda _:None)
        with patch("quantedge.maintenance_history.shutil.disk_usage") as usage:
            usage.return_value.free=2*1024**3
            return run("BTCUSDT","1h",self.floor,root,lookback=3,lag=2,
                       today=lambda:self.today,collector=collector,**kwargs)

    def test_missing_pin_recovery_and_restart(self):
        with TemporaryDirectory() as root:
            calls=[]
            missing=date(2024,12,31)
            def first(spec):
                calls.append(spec.day)
                if spec.day==missing:
                    raise HTTPError(spec.url,404,"not published",None,None)
                return fixture(spec)
            report=self.execute(root,first,cycles=3)
            self.assertFalse(report["complete"])
            self.assertEqual(report["counts"],{"ACQUIRED":2,"FAILED":1})
            calls.clear()
            def second(spec):
                calls.append(spec.day)
                return fixture(spec)
            report=self.execute(root,second)
            self.assertTrue(report["complete"])
            self.assertEqual(calls,[missing])
            self.assertEqual(report["counts"],{"ACQUIRED":1,"REUSED_VERIFIED":2})
            calls.clear()
            self.assertTrue(self.execute(root,second)["complete"])
            self.assertEqual(calls,[])

    def test_custody_failure_does_not_replace_pin(self):
        with TemporaryDirectory() as root:
            result=self.execute(root,fixture)
            first=result["last_cycle"]["days"][0]
            target=Path(root)/first["dataset_id"]/"source.zip"
            target.write_bytes(b"tampered")
            def forbidden(spec):
                self.fail("pinned dataset must not be redownloaded")
            self.assertFalse(self.execute(root,forbidden)["complete"])
            self.assertEqual(target.read_bytes(),b"tampered")

    def test_rate_limit_stops_invocation(self):
        with TemporaryDirectory() as root:
            calls=[]
            def limited(spec):
                calls.append(spec.day)
                raise HTTPError(spec.url,429,"limited",None,None)
            result=self.execute(root,limited,cycles=4)
            self.assertFalse(result["complete"])
            self.assertEqual(calls,[self.floor])

    def test_reserved_dates_and_bounds(self):
        self.assertEqual(bounds("BTCUSDT","1h",self.floor,self.today,3,2),
                         (self.floor,date(2025,1,1)))
        with self.assertRaises(AdmissionBlocked):
            bounds("BTCUSDT","1h",self.floor,date(2025,2,3),3,2)
        for lookback,lag in ((0,2),(32,2),(3,0),(3,8),(True,2)):
            with self.assertRaises(ValueError):
                bounds("BTCUSDT","1h",self.floor,self.today,lookback,lag)

    def test_stop_before_fetch(self):
        with TemporaryDirectory() as root:
            stop=Event()
            stop.set()
            def forbidden(spec):
                self.fail("stopped invocation must not fetch")
            result=self.execute(root,forbidden,stop=stop)
            self.assertEqual(result["counts"],{})
            self.assertIsNone(result["last_cycle"])
            self.assertFalse(result["complete"])
            self.assertTrue(result["stopped"])
            self.assertEqual(result["cycles_completed"],0)
