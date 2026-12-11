from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
import unittest
import test_research_worker as worker
from quantedge.research_queue import Queue, LEASE_SECONDS
from quantedge.research_worker import work_once
from quantedge.research_scheduler import run
from quantedge.research_backup import backup, restore
from quantedge.scheduler_evidence import payload, reconcile
from quantedge.signed_budget import current

class BackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        worker.WorkerTests.setUpClass.__func__(cls)
    grant = worker.WorkerTests.grant
    envelope = worker.WorkerTests.envelope

    def test_completed_snapshot_and_tamper_rejection(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            q=Queue(root/"source",self.policy)
            jid=q.submit(self.envelope(current()))
            self.assertEqual(work_once(q)["status"],"COMPLETE")
            original=payload(q,jid)
            expected=backup(q,root/"backup")
            summary=restore(root/"backup",root/"restored",self.policy,expected_sha256=expected)
            copy=Queue(root/"restored",self.policy)
            self.assertEqual(payload(copy,jid),original)
            self.assertEqual((summary["reserved"],summary["started"]),(7,7))
            for operation in (copy.claim,copy.recover,lambda:run(copy),lambda:copy.submit(self.envelope(current()))):
                with self.assertRaises(PermissionError):
                    operation()
            with self.assertRaises(FileExistsError):
                restore(root/"backup",root/"restored",self.policy,expected_sha256=expected)
            with self.assertRaises(ValueError):
                restore(root/"backup",root/"wrong",self.policy,expected_sha256="0"*64)
            self.assertFalse((root/"wrong").exists())
            (root/"backup"/("job-"+jid)/"report.json").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                restore(root/"backup",root/"bad",self.policy,expected_sha256=expected)
            self.assertFalse((root/"bad").exists())

    def test_active_rejected_and_interrupted_budget_preserved(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            q=Queue(root/"source",self.policy)
            at=current()
            q.submit(self.envelope(at),at=at)
            with self.assertRaises(PermissionError):
                backup(q,root/"pending")
            self.assertFalse((root/"pending").exists())
            q.claim(at=at)
            with self.assertRaises(PermissionError):
                backup(q,root/"active")
            q.recover(at=at+timedelta(seconds=LEASE_SECONDS))
            expected=backup(q,root/"backup")
            restore(root/"backup",root/"restored",self.policy,expected_sha256=expected)
            state=reconcile(Queue(root/"restored",self.policy))
            self.assertEqual(state["reserved"],7)
            self.assertEqual(state["jobs"][0]["status"],"INTERRUPTED")

    def test_unsafe_member_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            q=Queue(root/"source",self.policy)
            (q.root/"unexpected").symlink_to(root/"absent")
            with self.assertRaises(ValueError):
                backup(q,root/"backup")
            self.assertFalse((root/"backup").exists())
