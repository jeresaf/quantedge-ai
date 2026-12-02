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
