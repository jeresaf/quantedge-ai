from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime,timedelta,timezone
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from contextlib import closing
import subprocess
import unittest
from quantedge.signed_budget import Policy,Budget,validate,message,DER_PREFIX,OPENSSL
from quantedge.admission import require_open,AdmissionBlocked

AT=datetime(2026,1,1,tzinfo=timezone.utc)
H="a"*64
class SignedBudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name);cls.keys={}
        for role in ("owner","reviewer"):
            private=cls.root/(role+".pem")
            subprocess.run([OPENSSL,"genpkey","-algorithm","ED25519","-out",str(private)],check=True,capture_output=True)
            public=subprocess.check_output([OPENSSL,"pkey","-in",str(private),"-pubout","-outform","DER"])
            if public[:len(DER_PREFIX)]!=DER_PREFIX or len(public)!=len(DER_PREFIX)+32:
                raise AssertionError("unexpected public-key format")
            cls.keys[role]=public[len(DER_PREFIX):].hex()
        cls.policy=Policy(cls.keys["owner"],cls.keys["reviewer"],H,ceiling=4)
    def grant(self,**changes):
        g={"schema":1,"mode":"SYNTHETIC_ONLY","policy_id":self.policy.identity,"campaign_id":"b"*64,
           "fixture_sha256":"c"*64,"evidence_sha256":H,"nonce":"d"*64,"not_before":AT.isoformat(),
           "expires":(AT+timedelta(hours=1)).isoformat(),"start":"2024-01-01","end":"2024-01-02","attempts":3}
        g.update(changes)
        with TemporaryDirectory() as t:
            p=Path(t)/"message";p.write_bytes(message(g));sigs={}
            for role in ("owner","reviewer"):
                sigs[role]=subprocess.check_output([OPENSSL,"pkeyutl","-sign","-inkey",str(self.root/(role+".pem")),"-rawin","-in",str(p)]).hex()
        return {"grant":g,"signatures":sigs}
    def test_dual_signature_and_binding(self):
        env=self.grant()
        self.assertEqual(len(validate(env,self.policy,AT)),64)
        changed=deepcopy(env);changed["grant"]["attempts"]=2
        with self.assertRaises(PermissionError): validate(changed,self.policy,AT)
        changed=deepcopy(env);changed["signatures"]["reviewer"]=changed["signatures"]["owner"]
        with self.assertRaises(PermissionError): validate(changed,self.policy,AT)
        with self.assertRaises(ValueError): Policy(self.keys["owner"],self.keys["owner"],H)
        with self.assertRaises(PermissionError): validate(self.grant(evidence_sha256="e"*64),self.policy,AT)
        with self.assertRaises(PermissionError): validate(self.grant(mode="LIVE"),self.policy,AT)
        with self.assertRaises(AdmissionBlocked): validate(self.grant(start="2025-02-01",end="2025-02-02"),self.policy,AT)
        with self.assertRaises(PermissionError): validate(env,self.policy,AT+timedelta(hours=1))
        with self.assertRaises(PermissionError): validate(env,self.policy,AT-timedelta(seconds=1))
    def test_reservation_restart_failure_and_closure(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"budget.sqlite3";b=Budget(path,self.policy);env=self.grant()
            gid=b.admit(env,at=AT)
            with self.assertRaises(PermissionError): b.admit(env,at=AT)
            with self.assertRaises(PermissionError): b.admit(self.grant(campaign_id="e"*64,nonce="f"*64,attempts=2),at=AT)
            seq=b.begin(gid,"first",H,at=AT);self.assertEqual(seq,1)
            b.finish(gid,seq,"FAILED",H,at=AT)
            b.begin(gid,"unresolved",H,at=AT)
            with self.assertRaises(PermissionError): b.begin(gid,"first",H,at=AT)
            b.close(gid,"fixture complete",at=AT)
            b=Budget(path,self.policy);r=b.inspect()
            self.assertEqual((r["reserved"],r["unallocated"],r["started"]),(3,1,2))
            self.assertEqual([t["status"] for t in r["grants"][0]["trials"]],["FAILED","UNRESOLVED"])
            with self.assertRaises(PermissionError): b.begin(gid,"after-close",H,at=AT)
            # Closure is not a refund; a different campaign can reserve only the remaining one.
            b.admit(self.grant(campaign_id="e"*64,nonce="f"*64,attempts=1),at=AT)
            self.assertEqual(b.inspect()["reserved"],4)
            with self.assertRaises(PermissionError): Budget(path,Policy(self.keys["owner"],self.keys["reviewer"],H,ceiling=5))
            with self.assertRaises(AdmissionBlocked): require_open()
    def test_concurrent_reservation_and_attempt_cap(self):
        with TemporaryDirectory() as t:
            b=Budget(Path(t)/"budget.sqlite3",self.policy)
            grants=(self.grant(),self.grant(campaign_id="e"*64,nonce="f"*64))
            def admit(env):
                try: return b.admit(env,at=AT)
                except PermissionError: return None
            with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(admit,grants))
            self.assertEqual(sum(x is not None for x in results),1)
            gid=next(x for x in results if x)
            def begin(i):
                try: return b.begin(gid,"t"+str(i),H,at=AT)
                except PermissionError: return None
            with ThreadPoolExecutor(max_workers=6) as pool: seq=list(pool.map(begin,range(6)))
            self.assertEqual(sorted(x for x in seq if x is not None),[1,2,3])
            self.assertEqual(b.inspect()["started"],3)
    def test_expiry_and_tampered_envelope(self):
        with TemporaryDirectory() as t:
            b=Budget(Path(t)/"budget.sqlite3",self.policy);gid=b.admit(self.grant(),at=AT)
            with self.assertRaises(PermissionError): b.begin(gid,"expired",H,at=AT+timedelta(hours=1))
            seq=b.begin(gid,"valid",H,at=AT)
            b.finish(gid,seq,"OK",H,at=AT+timedelta(hours=2))
            with self.assertRaises(PermissionError): b.finish(gid,seq,"OK",H,at=AT+timedelta(hours=2))
            with closing(b.connect()) as db,db: db.execute("UPDATE grant_record SET allowance=2")
            with self.assertRaises(ValueError): b.inspect()

    def test_one_shot_aggregate_and_replay(self):
        from quantedge.holdout_rehearsal import plan,evaluate_once
        from quantedge.experiment_registry import canonical,digest
        from hashlib import sha256
        from unittest.mock import patch
        with TemporaryDirectory() as t:
            root=Path(t);path=root/"fixture.json"
            raw=canonical({"schema":1,"classification":"SYNTHETIC_ONLY","pairs":[[1,1]]*60+[[0,1]]*20+[[0,0]]*20}).encode()
            path.write_bytes(raw);h=sha256(raw).hexdigest()
            env=self.grant(attempts=1,fixture_sha256=h,campaign_id=digest(plan(h,"2024-01-01","2024-01-02")))
            b=Budget(root/"budget.sqlite3",self.policy)
            def read(path,expected):
                self.assertEqual(b.inspect()["started"],1)
                from quantedge.holdout_rehearsal import read_fixture
                return original(path,expected)
            from quantedge.holdout_rehearsal import read_fixture as original
            with patch("quantedge.holdout_rehearsal.read_fixture",side_effect=read):
                report=evaluate_once(b,env,path,at=AT)
            self.assertEqual((report["observations"],report["agreements"],report["reference_positive"]),(100,80,80))
            self.assertFalse(report["holdout_release"]);self.assertFalse(report["production_admission"])
            self.assertNotIn("pairs",report)
            retained=b.inspect()["grants"][0]
            self.assertEqual(retained["trials"][0]["result_sha256"],report["report_sha256"])
            with patch("quantedge.holdout_rehearsal.read_fixture",side_effect=AssertionError("must not read")):
                with self.assertRaises(PermissionError): evaluate_once(b,env,path,at=AT)
                # A new nonce cannot repeat the exact committed campaign.
                other=self.grant(attempts=1,fixture_sha256=h,campaign_id=env["grant"]["campaign_id"],nonce="f"*64)
                with self.assertRaises(PermissionError): evaluate_once(b,other,path,at=AT)
    def test_one_shot_failure_consumes_allowance(self):
        from quantedge.holdout_rehearsal import plan,evaluate_once
        from quantedge.experiment_registry import digest
        from unittest.mock import patch
        with TemporaryDirectory() as t:
            root=Path(t);b=Budget(root/"budget.sqlite3",self.policy)
            h="c"*64
            env=self.grant(attempts=1,fixture_sha256=h,campaign_id=digest(plan(h,"2024-01-01","2024-01-02")))
            with self.assertRaisesRegex(ValueError,"allowance consumed"):
                evaluate_once(b,env,root/"missing.json",at=AT)
            r=b.inspect();self.assertEqual((r["reserved"],r["started"]),(1,1))
            self.assertEqual(r["grants"][0]["trials"][0]["status"],"FAILED")
            self.assertIsNotNone(r["grants"][0]["closure"])
            with patch("quantedge.holdout_rehearsal.read_fixture",side_effect=AssertionError("must not read")):
                with self.assertRaises(PermissionError): evaluate_once(b,env,root/"missing.json",at=AT)
                with self.assertRaises(PermissionError): evaluate_once(b,self.grant(),root/"missing.json",at=AT)
    def test_one_shot_concurrent_and_invalid_fixture(self):
        from quantedge.holdout_rehearsal import plan,evaluate_once
        from quantedge.experiment_registry import canonical,digest
        from hashlib import sha256
        with TemporaryDirectory() as t:
            root=Path(t);path=root/"fixture.json"
            raw=canonical({"schema":1,"classification":"SYNTHETIC_ONLY","pairs":[[0,0]]*100}).encode()
            path.write_bytes(raw);h=sha256(raw).hexdigest()
            env=self.grant(attempts=1,fixture_sha256=h,campaign_id=digest(plan(h,"2024-01-01","2024-01-02")))
            b=Budget(root/"budget.sqlite3",self.policy)
            def run(_):
                try:return evaluate_once(b,env,path,at=AT)
                except PermissionError:return None
            with ThreadPoolExecutor(max_workers=2) as pool: reports=list(pool.map(run,range(2)))
            self.assertEqual(sum(r is not None for r in reports),1)
            self.assertEqual(b.inspect()["started"],1)
            # A different signed fixture containing booleans is invalid.
            raw=canonical({"schema":1,"classification":"SYNTHETIC_ONLY","pairs":[[True,0]]*100}).encode()
            path.write_bytes(raw);h=sha256(raw).hexdigest()
            env=self.grant(attempts=1,nonce="f"*64,fixture_sha256=h,campaign_id=digest(plan(h,"2024-01-01","2024-01-02")))
            with self.assertRaisesRegex(ValueError,"allowance consumed"): evaluate_once(b,env,path,at=AT)
            self.assertEqual(b.inspect()["started"],2)

    def test_signed_pipeline_reconciles_all_operations(self):
        from quantedge.signed_pipeline import mandate,run,STAGES
        from quantedge.experiment_registry import digest
        from unittest.mock import patch
        m=mandate()
        # New synthetic policy; no production trust anchors.
        prior=self.policy
        self.policy=Policy(self.keys["owner"],self.keys["reviewer"],H,ceiling=7)
        try:
            env=self.grant(attempts=7,campaign_id=digest(m),fixture_sha256=m["fixture_sha256"],start=m["start"],end=m["end"])
            with TemporaryDirectory() as t:
                root=Path(t);b=Budget(root/"budget.sqlite3",self.policy)
                with patch("quantedge.synthetic_pipeline.plan",wraps=__import__("quantedge.synthetic_pipeline",fromlist=["plan"]).plan) as spy:
                    r=run(b,env,root/"output",at=AT)
                    self.assertEqual(spy.call_count,1)
                    self.assertEqual((r["reserved"],r["completed"]),(7,7))
                    self.assertEqual(tuple(x["label"] for x in r["receipts"]),STAGES)
                    self.assertFalse(r["production_admission"])
                    self.assertEqual(b.inspect()["started"],7)
                    self.assertEqual(b.inspect()["unallocated"],0)
                    with self.assertRaises(PermissionError):run(b,env,root/"second",at=AT)
                    self.assertEqual(spy.call_count,1)
                    self.assertFalse((root/"second").exists())
        finally:self.policy=prior

    def test_signed_pipeline_failure_and_wrong_mandate(self):
        from quantedge.signed_pipeline import mandate,run
        from quantedge.experiment_registry import digest
        from unittest.mock import patch
        m=mandate();prior=self.policy
        self.policy=Policy(self.keys["owner"],self.keys["reviewer"],H,ceiling=7)
        try:
            env=self.grant(attempts=7,campaign_id=digest(m),fixture_sha256=m["fixture_sha256"],start=m["start"],end=m["end"])
            wrong=self.grant(attempts=6,campaign_id=digest(m),fixture_sha256=m["fixture_sha256"],start=m["start"],end=m["end"])
            with TemporaryDirectory() as t:
                root=Path(t);b=Budget(root/"budget.sqlite3",self.policy)
                with patch("quantedge.synthetic_pipeline.plan",side_effect=RuntimeError("fixture fault")) as spy:
                    with self.assertRaises(PermissionError):run(b,wrong,root/"wrong",at=AT)
                    self.assertEqual(b.inspect()["reserved"],0)
                    with self.assertRaises(RuntimeError):run(b,env,root/"failed",at=AT)
                    self.assertEqual(spy.call_count,1)
                    state=b.inspect()
                    self.assertEqual((state["reserved"],state["started"],state["unallocated"]),(7,1,0))
                    self.assertEqual(state["grants"][0]["trials"][0]["status"],"FAILED")
                    self.assertIsNotNone(state["grants"][0]["closure"])
                    with self.assertRaises(PermissionError):run(b,env,root/"retry",at=AT)
                    self.assertEqual(spy.call_count,1)
        finally:self.policy=prior
