from datetime import timedelta
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch
import unittest
import test_research_worker as worker
from quantedge.research_queue import Queue, LEASE_SECONDS
from quantedge.signed_budget import current
from quantedge.research_scheduler import run, health

class SchedulerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        worker.WorkerTests.setUpClass.__func__(cls)
    grant = worker.WorkerTests.grant
    envelope = worker.WorkerTests.envelope

    def test_real_worker_and_restart(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            at = current()
            q.submit(self.envelope(at), at=at)
            self.assertEqual(run(q)["outcomes"], {"COMPLETE":1})
            q = Queue(root, self.policy)
            self.assertEqual(run(q)["outcomes"], {"IDLE":1})
            self.assertEqual(health(q)["counts"], {"COMPLETE":1,"IDLE":1})
            self.assertEqual(q.budget.inspect()["started"], 7)

    def test_recovery_never_retries(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            at = current()-timedelta(seconds=LEASE_SECONDS+5)
            q.submit(self.envelope(at), at=at)
            q.claim(at=at)
            self.assertEqual(run(q)["outcomes"], {"IDLE":1})
            self.assertEqual(q.inspect()["jobs"][0]["status"], "INTERRUPTED")
            self.assertEqual(q.budget.inspect()["started"], 0)

    def test_error_stop_and_bounds(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            self.assertIsNone(health(q)["latest"])
            for kwargs in ({"cycles":0},{"cycles":True},{"cycles":10001},
                           {"interval":0},{"interval":301},{"interval":True}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    run(q, **kwargs)
            with patch("quantedge.research_scheduler.work_once",side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    run(q)
            self.assertEqual(health(q)["counts"], {"ERROR":1})
            stop = Event()
            stop.set()
            with patch("quantedge.research_scheduler.work_once") as w:
                self.assertEqual(run(q,stop=stop)["cycles"],0)
                w.assert_not_called()

    def test_reject_other_queue(self):
        with self.assertRaises(ValueError):
            run(None)
        with self.assertRaises(ValueError):
            health(None)
