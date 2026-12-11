from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import os
import subprocess
import sys
import test_research_worker as worker
from quantedge.research_queue import Queue
from quantedge.research_scheduler import run, health
from quantedge.supervisor_lock import ownership
from quantedge.signed_budget import current

class SupervisorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        worker.WorkerTests.setUpClass.__func__(cls)

    def test_exclusion_and_release(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            with ownership(q.root):
                with self.assertRaisesRegex(RuntimeError, "already active"):
                    run(q)
            self.assertEqual(run(q)["outcomes"], {"IDLE":1})

    def test_abandoned_cycle(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            run(q)
            with closing(q.connect()) as db, db:
                db.execute("INSERT INTO scheduler_cycle(started,outcome) VALUES (?, 'RUNNING')",
                           (current().isoformat(),))
            self.assertEqual(health(q)["counts"]["RUNNING"], 1)
            run(Queue(root, self.policy))
            self.assertEqual(health(q)["counts"], {"IDLE":2,"INTERRUPTED":1})
            self.assertEqual(q.budget.inspect()["reserved"], 0)

    def test_process_exit_releases_lock(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            code = ("import os,sys;from pathlib import Path;"
                    "from quantedge.supervisor_lock import ownership;"
                    "lock=ownership(Path(sys.argv[1]));lock.__enter__();os._exit(0)")
            subprocess.run([sys.executable,"-c",code,str(q.root)],check=True,timeout=10)
            self.assertEqual(run(q)["outcomes"], {"IDLE":1})

    def test_unsafe_lock(self):
        with TemporaryDirectory() as root:
            q = Queue(root, self.policy)
            target = Path(root)/"other"
            target.write_text("untouched")
            (Path(root)/"scheduler.lock").symlink_to(target)
            with self.assertRaises(OSError):
                run(q)
            self.assertEqual(target.read_text(),"untouched")
