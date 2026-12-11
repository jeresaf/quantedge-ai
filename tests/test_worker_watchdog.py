from datetime import timedelta
from unittest.mock import patch
import subprocess
import sys
import unittest
from quantedge.signed_budget import current
from quantedge.worker_watchdog import check, communicate

class WatchdogTests(unittest.TestCase):
    def job(self):
        return {"job_id":"job","deadline":(current()+timedelta(seconds=90)).isoformat()}

    def test_activity_states(self):
        job = self.job()
        for status,elapsed,allowed in (
            ("RECENT_ACTIVITY",40,True),("AWAITING_START",1,True),
            ("AWAITING_START",20,False),("STALE_ACTIVITY",31,False),
            ("ACTIVITY_UNKNOWN",1,False),("CLOCK_REGRESSION",1,False),
            ("INTERRUPTED",1,False),("COMPLETE",1,False)):
            with self.subTest(status=status,elapsed=elapsed):
                with patch("quantedge.worker_watchdog.inspect",return_value={"jobs":[{"job_id":"job","status":status}]}):
                    if allowed:
                        check(None,job,elapsed)
                    else:
                        with self.assertRaises(PermissionError):
                            check(None,job,elapsed)

    def test_expired_and_missing(self):
        job = self.job()
        with patch("quantedge.worker_watchdog.inspect",return_value={"jobs":[]}):
            with self.assertRaises(PermissionError):
                check(None,job,0)
        job["deadline"] = current().isoformat()
        with self.assertRaises(TimeoutError):
            check(None,job,0)

    def test_watchdog_terminates_actual_child(self):
        with subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],
                              stdin=subprocess.PIPE,start_new_session=True) as p:
            with patch("quantedge.worker_watchdog.POLL_SECONDS",0.05), patch(
                "quantedge.worker_watchdog.inspect",return_value={"jobs":[{"job_id":"job","status":"STALE_ACTIVITY"}]}):
                with self.assertRaises(PermissionError):
                    communicate(p,b"",None,self.job(),5)
            self.assertEqual(p.returncode,-9)

    def test_wall_timeout_terminates_actual_child(self):
        with subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],
                              stdin=subprocess.PIPE,start_new_session=True) as p:
            with patch("quantedge.worker_watchdog.POLL_SECONDS",0.05), patch(
                "quantedge.worker_watchdog.check"):
                with self.assertRaises(TimeoutError):
                    communicate(p,b"",None,self.job(),0.15)
            self.assertEqual(p.returncode,-9)

    def test_success_preserves_input(self):
        with subprocess.Popen([sys.executable,"-c","import sys;sys.exit(0 if sys.stdin.buffer.read()==b'one' else 1)"],
                              stdin=subprocess.PIPE,start_new_session=True) as p:
            communicate(p,b"one",None,self.job(),5)
            self.assertEqual(p.returncode,0)
