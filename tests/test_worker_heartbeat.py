from pathlib import Path
import subprocess
import sys
from threading import Event
from unittest.mock import patch
import unittest
from quantedge.worker_heartbeat import periodic

class HeartbeatTests(unittest.TestCase):
    def test_periodic_calls_and_shutdown(self):
        seen = Event()
        calls = []
        class Queue:
            def heartbeat(self, jid, token):
                calls.append((jid, token))
                seen.set()
        with patch("quantedge.worker_heartbeat.INTERVAL", 0.01):
            with periodic(Queue(), "job", "token"):
                self.assertTrue(seen.wait(5))
            count = len(calls)
        self.assertGreaterEqual(count, 1)
        self.assertEqual(calls, [("job", "token")]*count)

    def test_heartbeat_failure_terminates_child(self):
        # Run destructive fail-closed behavior in a dedicated subprocess.
        code = """
import time
from quantedge import worker_heartbeat as h
class Queue:
    def heartbeat(self, jid, token):
        raise PermissionError("claim expired")
h.INTERVAL = 0.01
with h.periodic(Queue(), "job", "token"):
    time.sleep(10)
"""
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run([sys.executable, "-c", code], cwd=root,
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 74, result.stderr)

    def test_body_exception_propagates(self):
        with self.assertRaisesRegex(ValueError, "body failed"):
            with periodic(object(), "job", "token"):
                raise ValueError("body failed")
