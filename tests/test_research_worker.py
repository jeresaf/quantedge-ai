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
import test_signed_budget as signing

# Reuse only signing helpers, not inherited test cases.
class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signing.SignedBudgetTests.setUpClass.__func__(cls)
        cls.policy=Policy(cls.keys["owner"],cls.keys["reviewer"],"a"*64,ceiling=7)
    grant=signing.SignedBudgetTests.grant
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
            self.assertEqual((q.budget.inspect()["reserved"],q.budget.inspect()["started"]),(7,0))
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
            with patch("quantedge.research_worker.launch",side_effect=OSError("launch failure")):
                r=work_once(q)
            self.assertEqual(r["status"],"FAILED");self.assertIsNone(work_once(q))
            self.assertEqual((q.budget.inspect()["reserved"],q.budget.inspect()["started"]),(7,0))
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);q.submit(self.envelope(at),at=at)
            q.recover(at=at+timedelta(hours=1))
            self.assertEqual(q.inspect()["jobs"][0]["status"],"EXPIRED")
            self.assertIsNone(q.claim(at=at+timedelta(hours=1)))

    def test_atomic_reservation_rollback_and_worker_guard(self):
        from contextlib import closing
        from quantedge.signed_pipeline import STAGES
        at=current()
        with TemporaryDirectory() as t:
            q=Queue(t,self.policy);jid=q.submit(self.envelope(at),at=at)
            with closing(q.connect()) as db,db:
                db.execute("CREATE TRIGGER reject_claim BEFORE INSERT ON claim BEGIN SELECT RAISE(ABORT,'injected claim failure'); END")
            import sqlite3
            with self.assertRaises(sqlite3.IntegrityError):q.claim(at=at)
            self.assertEqual(q.budget.inspect()["reserved"],0)
            self.assertEqual(q.inspect()["jobs"][0]["status"],"QUEUED")
            with closing(q.connect()) as db,db:db.execute("DROP TRIGGER reject_claim")
            claim=q.claim(at=at);self.assertEqual(q.budget.inspect()["reserved"],7)
            guard=q.guard(jid,claim["token"])
            with self.assertRaises(PermissionError):q.budget._begin(jid,STAGES[0],"a"*64,at=at,guard=guard)
            q.start_worker(jid,claim["token"],at=at)
            with self.assertRaises(PermissionError):q.start_worker(jid,claim["token"],at=at)
            q.budget._begin(jid,STAGES[0],"a"*64,at=at,guard=guard)
            with self.assertRaises(PermissionError):q.budget._begin(jid,STAGES[1],"a"*64,at=at+timedelta(seconds=LEASE_SECONDS),guard=guard)
            self.assertEqual(q.budget.inspect()["started"],1)
    def test_legacy_ledger_requires_manual_reconciliation(self):
        with TemporaryDirectory() as t:
            (Path(t)/"budget.sqlite3").touch()
            with self.assertRaises(PermissionError):Queue(t,self.policy)

    def test_reconciliation_and_detached_custody_signature(self):
        from quantedge.scheduler_evidence import reconcile,payload,message,verify_attestation
        from quantedge.signed_budget import OPENSSL,DER_PREFIX
        from contextlib import closing
        import subprocess
        at=current()
        with TemporaryDirectory() as t:
            root=Path(t);q=Queue(root,self.policy);jid=q.submit(self.envelope(at),at=at)
            self.assertEqual(reconcile(q)["reserved"],0)
            self.assertEqual(work_once(q)["status"],"COMPLETE")
            r=reconcile(q)
            self.assertEqual((r["reserved"],r["started"],r["unallocated"]),(7,7,0))
            body=payload(q,jid)
            key=root/"custodian.pem";msg=root/"msg"
            subprocess.run([OPENSSL,"genpkey","-algorithm","ED25519","-out",str(key)],check=True,capture_output=True)
            pub=subprocess.check_output([OPENSSL,"pkey","-in",str(key),"-pubout","-outform","DER"])[len(DER_PREFIX):].hex()
            msg.write_bytes(message(body))
            sig=subprocess.check_output([OPENSSL,"pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(msg)]).hex()
            env={"payload":body,"signature":sig}
            self.assertEqual(verify_attestation(q,jid,env,custodian_key=pub)["status"],"DETACHED_SYNTHETIC_SIGNATURE_VERIFIED")
            with self.assertRaises(PermissionError):verify_attestation(q,jid,env,custodian_key=self.policy.owner_key)
            with self.assertRaises(PermissionError):verify_attestation(q,jid,dict(env,signature="0"*128),custodian_key=pub)
            report=root/("job-"+jid)/"report.json";original=report.read_bytes()
            report.write_bytes(original+b" ")
            with self.assertRaises(ValueError):verify_attestation(q,jid,env,custodian_key=pub)
            report.write_bytes(original)
            # Keep foreign-key enforcement enabled; remove the dependent
            # activity record before injecting missing worker-start evidence.
            import sqlite3
            with self.assertRaises(sqlite3.IntegrityError):
                with closing(q.connect()) as db,db:
                    db.execute("DELETE FROM worker_start WHERE job_id=?",(jid,))
            with closing(q.connect()) as db,db:
                self.assertEqual(db.execute("DELETE FROM worker_activity WHERE job_id=?",(jid,)).rowcount,1)
                self.assertEqual(db.execute("DELETE FROM worker_start WHERE job_id=?",(jid,)).rowcount,1)
            with self.assertRaisesRegex(ValueError,"worker start"):reconcile(q)
