from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import unittest
from quantedge.signed_budget import Policy,current
from quantedge.signed_pipeline import mandate
from quantedge.research_queue import Queue,LEASE_SECONDS
from quantedge.research_worker import work_once
from quantedge.experiment_registry import digest
from test_signed_budget import SignedBudgetTests as _SigningFixtures

# Reuse only signing helpers, not inherited test cases.
class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _SigningFixtures.setUpClass.__func__(cls)
        cls.policy=Policy(cls.keys["owner"],cls.keys["reviewer"],"a"*64,ceiling=7)
    grant=_SigningFixtures.grant
    def envelope(self,at):
        m=mandate()
        return self.grant(attempts=7,campaign_id=digest(m),fixture_sha256=m["fixture_sha256"],start=m["start"],end=m["end"],not_before=at.isoformat(),expires=(at+timedelta(hours=1)).isoformat())
    def test_claim_race_and_expired_lease_never_retries(self):
        at=current()
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);env=self.envelope(at);jid=q.submit(env,at=at)
            with self.assertRaises(PermissionError):q.submit(env,at=at)
            with ThreadPoolExecutor(max_workers=4) as pool: claims=list(pool.map(lambda _:q.claim(at=at),range(4)))
            self.assertEqual(sum(x is not None for x in claims),1)
            claim=next(c for c in claims if c)
            q=Queue(t,self.policy)
            q.recover(at=at+timedelta(seconds=LEASE_SECONDS))
            self.assertEqual(q.inspect()["jobs"][0]["status"],"INTERRUPTED")
            with self.assertRaises(PermissionError):q.finish(jid,claim["token"],"COMPLETE",{},at=at+timedelta(seconds=LEASE_SECONDS))
            self.assertIsNone(q.claim(at=at+timedelta(seconds=LEASE_SECONDS+1)))
    def test_subprocess_success_and_persistent_no_retry(self):
        at=current()
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);jid=q.submit(self.envelope(at),at=at)
            result=work_once(q)
            self.assertEqual(result["status"],"COMPLETE",result)
            self.assertEqual(result["evidence"]["operations"],7)
            self.assertEqual(result["evidence"]["real_orders"],0)
            self.assertTrue((Path(t)/("job-"+jid)/"signed-reconciliation.json").is_file())
            self.assertIsNone(work_once(Queue(t,self.policy)))
    def test_failed_launch_no_retry_and_expired_unclaimed(self):
        at=current()
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);q.submit(self.envelope(at),at=at)
            with patch("quantedge.research_worker.subprocess.Popen",side_effect=OSError("launch failure")):
                r=work_once(q)
            self.assertEqual(r["status"],"FAILED");self.assertIsNone(work_once(q))
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);q.submit(self.envelope(at),at=at)
            q.recover(at=at+timedelta(hours=1))
            self.assertEqual(q.inspect()["jobs"][0]["status"],"EXPIRED")
            self.assertIsNone(q.claim(at=at+timedelta(hours=1)))
