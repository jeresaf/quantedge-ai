from contextlib import closing
from datetime import timedelta
from tempfile import TemporaryDirectory
import unittest
import test_research_worker as worker
from quantedge.research_queue import Queue, LEASE_SECONDS
from quantedge.signed_budget import current
from quantedge.worker_health import inspect

class WorkerHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        worker.WorkerTests.setUpClass.__func__(cls)
    grant = worker.WorkerTests.grant
    envelope = worker.WorkerTests.envelope

    def test_lifecycle(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            at = current()
            jid = q.submit(self.envelope(at), at=at)
            claim = q.claim(at=at)
            token = claim["token"]
            def status(seconds):
                return inspect(q, at=at+timedelta(seconds=seconds))["jobs"][0]["status"]
            self.assertEqual(status(0), "AWAITING_START")
            with self.assertRaises(PermissionError):
                q.heartbeat(jid, token, at=at)
            q.start_worker(jid, token, at=at)
            self.assertEqual(status(0), "RECENT_ACTIVITY")
            self.assertEqual(status(30), "STALE_ACTIVITY")
            with self.assertRaises(PermissionError):
                q.heartbeat(jid, "0"*64, at=at+timedelta(seconds=31))
            q.heartbeat(jid, token, at=at+timedelta(seconds=31))
            self.assertEqual(status(31), "RECENT_ACTIVITY")
            self.assertEqual(status(30), "CLOCK_REGRESSION")
            with self.assertRaises(PermissionError):
                q.heartbeat(jid, token, at=at+timedelta(seconds=30))
            self.assertEqual(status(LEASE_SECONDS), "LEASE_EXPIRED")
            with self.assertRaises(PermissionError):
                q.heartbeat(jid, token, at=at+timedelta(seconds=LEASE_SECONDS))
            q.recover(at=at+timedelta(seconds=LEASE_SECONDS))
            self.assertEqual(status(LEASE_SECONDS), "INTERRUPTED")
            self.assertEqual(q.budget.inspect()["reserved"], 7)
            self.assertEqual(q.budget.inspect()["started"], 0)
            self.assertNotIn(token, str(inspect(q)))

    def test_guard_activity_is_transactional(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            at = current()
            jid = q.submit(self.envelope(at), at=at)
            token = q.claim(at=at)["token"]
            q.start_worker(jid, token, at=at)
            later = at+timedelta(seconds=10)
            with self.assertRaises(RuntimeError):
                with closing(q.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    q.guard(jid, token)(db, later)
                    raise RuntimeError("rollback")
            self.assertEqual(inspect(q, at=later)["jobs"][0]["last_seen"], at.isoformat())
            with closing(q.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                q.guard(jid, token)(db, later)
            self.assertEqual(inspect(q, at=later)["jobs"][0]["last_seen"], later.isoformat())
            q.finish(jid, token, "FAILED", {}, at=later)
            with self.assertRaises(PermissionError):
                q.heartbeat(jid, token, at=later)

    def test_bounds(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            for value in (0, 121, True, 1.5):
                with self.assertRaises(ValueError):
                    inspect(q, stale_seconds=value)
            self.assertEqual(inspect(q)["jobs"], [])
