from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantedge.experiment_registry import canonical
from quantedge.intelligence_architecture import rehearse
from quantedge.intelligence_checkpoint import view
from quantedge.intelligence_portability import FORMAT
from quantedge.intelligence_invocations import create,snapshot,invoke,reserve,recover,finish

def fixture(root,mode="normal",deadline=3000):
    plan=rehearse("nominal")
    state=view(plan,plan["events"][:1],"PENDING")
    raw=(canonical({"format":FORMAT,"state":state})+"\n").encode()
    checkpoint=root/"checkpoint.json"
    checkpoint.write_bytes(raw)
    path=root/"invocation.db"
    initial=create(checkpoint,path,hashlib.sha256(raw).hexdigest(),"SUPERVISOR",deadline,mode)
    return path,initial["policy"]["sha256"],initial

class InvocationTests(unittest.TestCase):
    def test_real_subprocess_success_and_duplicate_denial(self):
        with TemporaryDirectory() as tmp:
            path,sha,initial=fixture(Path(tmp))
            self.assertEqual(initial["status"],"READY")
            result=invoke(path,sha)
            self.assertEqual(result["status"],"SUCCEEDED")
            self.assertIs(result["response"]["product"]["execution_allowed"],False)
            self.assertEqual(result["attempts_reserved"],1)
            self.assertEqual(result["model_calls"],0)
            self.assertEqual(snapshot(path,sha),result)
            with self.assertRaises(PermissionError):
                invoke(path,sha)

    def test_real_subprocess_fault_modes(self):
        for mode,status in (("timeout","TIMED_OUT"),("failure","PROCESS_FAILED"),
                            ("invalid","INVALID_RESPONSE"),("oversized","OUTPUT_LIMIT")):
            with self.subTest(mode=mode),TemporaryDirectory() as tmp:
                path,sha,_=fixture(Path(tmp),mode,200 if mode=="timeout" else 3000)
                result=invoke(path,sha)
                self.assertEqual(result["status"],status)
                self.assertIsNone(result["response"])
                self.assertEqual(result["attempts_reserved"],1)
                self.assertFalse(result["automatic_retry"])
                self.assertEqual(snapshot(path,sha),result)
                with self.assertRaises(PermissionError):
                    invoke(path,sha)

    def test_interrupted_reservation_fences_late_completion(self):
        with TemporaryDirectory() as tmp:
            path,sha,_=fixture(Path(tmp))
            _,reserved=reserve(path,sha)
            self.assertEqual(snapshot(path,sha)["status"],"STARTED")
            with self.assertRaises(PermissionError):
                invoke(path,sha)
            result=recover(path,sha,reserved["head"])
            self.assertEqual(result["status"],"INTERRUPTED")
            with self.assertRaises(PermissionError):
                finish(path,sha,reserved["head"],"PROCESS_FAILED")
            self.assertEqual(snapshot(path,sha),result)

    def test_concurrent_reservation(self):
        with TemporaryDirectory() as tmp:
            path,sha,_=fixture(Path(tmp))
            def attempt(_):
                try:
                    reserve(path,sha)
                    return "RESERVED"
                except PermissionError:
                    return "DENIED"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["RESERVED","DENIED"])
            self.assertEqual(snapshot(path,sha)["attempts_reserved"],1)

    def test_launch_failure(self):
        with TemporaryDirectory() as tmp:
            path,sha,_=fixture(Path(tmp))
            with patch("quantedge.intelligence_invocations.subprocess.run",side_effect=OSError("fixture launch failure")):
                result=invoke(path,sha)
            self.assertEqual(result["status"],"LAUNCH_FAILED")
            self.assertIsNone(result["response"])

    def test_policy_mismatch_and_tamper(self):
        with TemporaryDirectory() as tmp:
            path,sha,initial=fixture(Path(tmp))
            with self.assertRaises(ValueError):
                invoke(path,"0"*64)
            self.assertEqual(snapshot(path,sha),initial)
            _,reserved=reserve(path,sha)
            recover(path,sha,reserved["head"])
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE invocation_event SET receipt='{}' WHERE seq=1")
            with self.assertRaises(ValueError):
                snapshot(path,sha)
