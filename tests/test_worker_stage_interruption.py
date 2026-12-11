"""Linux CI fault injection into a disposable actual worker, never production code."""
import os
from pathlib import Path
import signal
import threading
from tempfile import TemporaryDirectory
from time import monotonic,sleep
import unittest
from unittest.mock import patch
from quantedge.research_queue import Queue
from quantedge.research_worker import launch,work_once
from quantedge.scheduler_evidence import reconcile,payload
from quantedge.signed_budget import current
import test_research_worker as worker

class StageInterruptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        worker.WorkerTests.setUpClass.__func__(cls)
    grant=worker.WorkerTests.grant
    envelope=worker.WorkerTests.envelope

    def test_actual_worker_killed_before_first_receipt(self):
        with TemporaryDirectory() as tmp:
            q=Queue(tmp,self.policy)
            jid=q.submit(self.envelope(current()))
            threads=[]
            signals=[]
            # Execute the actual model operation, then stop before its signed
            # receipt is committed. Test-only child instrumentation.
            code="""import sys,os,signal
sys.path.insert(0,sys.argv[1])
from quantedge import synthetic_pipeline as pipeline
from quantedge.research_worker import child
original=pipeline.plan
def pause_after_plan(*args,**kwargs):
    result=original(*args,**kwargs)
    os.kill(os.getpid(),signal.SIGSTOP)
    return result
pipeline.plan=pause_after_plan
child()
"""
            def inject(cmd,root):
                process=launch([cmd[0],"-I","-c",code,cmd[-1]],root)
                def killer():
                    deadline=monotonic()+25
                    while monotonic()<deadline:
                        try:
                            status=Path("/proc")/str(process.pid)/"status"
                            state=next(l for l in status.read_text().splitlines() if l.startswith("State:"))
                        except (OSError,StopIteration):
                            return
                        if state.split()[1]=="T":
                            os.killpg(process.pid,signal.SIGKILL)
                            signals.append("SIGKILL_AFTER_MODEL")
                            return
                        sleep(.01)
                    try:
                        os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                thread=threading.Thread(target=killer,daemon=True)
                threads.append(thread)
                thread.start()
                return process
            with patch("quantedge.research_worker.launch",side_effect=inject):
                result=work_once(q)
            for thread in threads:
                thread.join(30)
            self.assertEqual(signals,["SIGKILL_AFTER_MODEL"])
            self.assertEqual(result["status"],"FAILED")
            state=reconcile(q)
            self.assertEqual((state["reserved"],state["started"]),(7,1))
            self.assertEqual(state["jobs"][0]["trials"][0]["label"],"model-calibration")
            self.assertEqual(state["jobs"][0]["trials"][0]["status"],"UNRESOLVED")
            self.assertIsNone(work_once(Queue(tmp,self.policy)))
            self.assertEqual(reconcile(q),state)
            with self.assertRaises(PermissionError):
                payload(q,jid)
