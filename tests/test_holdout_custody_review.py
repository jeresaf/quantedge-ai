from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest
from deployment.holdout_custody_review import verify,message,ZERO
from quantedge.experiment_registry import digest
from quantedge.signed_budget import OPENSSL,DER_PREFIX
from quantedge.admission import require_open,AdmissionBlocked

AT="2026-01-01T00:00:00+00:00"

class HoldoutCustodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name);cls.trust={"protocol_sha256":"a"*64,"implementation_commit":"b"*40}
        for role in ("custodian","reviewer"):
            p=cls.root/(role+".pem")
            subprocess.run([OPENSSL,"genpkey","-algorithm","ED25519","-out",str(p)],check=True,capture_output=True)
            pub=subprocess.check_output([OPENSSL,"pkey","-in",str(p),"-pubout","-outform","DER"])
            if len(pub)!=len(DER_PREFIX)+32 or not pub.startswith(DER_PREFIX):
                raise AssertionError("unexpected public key")
            cls.trust[role+"_key"]=pub[len(DER_PREFIX):].hex()

    def fixture(self):
        c={"schema":1,"classification":"SEALED_CUSTODY_EVIDENCE_ONLY",
           "protocol_sha256":"a"*64,"implementation_commit":"b"*40,
           "manifest_sha256":"c"*64,"period":["2025-02-01","2025-12-31"],
           "created_at":AT,"release_authorized":False}
        events=[];previous=ZERO
        for i,action in enumerate(("COMMITMENT_RECORDED","ACCESS_DENIED","SEALED"),1):
            e={"seq":i,"at":AT,"action":action,"commitment_sha256":digest(c),"previous_sha256":previous}
            e["sha256"]=digest(e);previous=e["sha256"];events.append(e)
        cp={"schema":1,"classification":"SEALED_CUSTODY_CHECKPOINT_ONLY",
            "trust_sha256":digest(self.trust),"commitment_sha256":digest(c),
            "event_count":3,"journal_head_sha256":previous,"sealed_at":AT,"release_authorized":False}
        sigs={}
        with TemporaryDirectory() as t:
            p=Path(t)/"message";p.write_bytes(message(cp))
            for role in ("custodian","reviewer"):
                sigs[role]=subprocess.check_output([OPENSSL,"pkeyutl","-sign","-inkey",str(self.root/(role+".pem")),"-rawin","-in",str(p)]).hex()
        return {"commitment":c,"events":events,"checkpoint":cp,"signatures":sigs},digest(cp)

    def test_signed_checkpoint_no_release(self):
        env,h=self.fixture();r=verify(env,self.trust,h)
        self.assertEqual(r["signatures_verified"],2)
        self.assertEqual(r["recorded_denials"],1)
        self.assertFalse(r["holdout_release_authorized"])
        self.assertEqual(r["manifest_contents"],"NOT_ACCESSED")
        with self.assertRaises(AdmissionBlocked):require_open()

    def test_wrong_checkpoint_and_signature(self):
        env,h=self.fixture()
        with self.assertRaises(PermissionError):verify(env,self.trust,"e"*64)
        env["signatures"]["reviewer"]=env["signatures"]["custodian"]
        with self.assertRaises(PermissionError):verify(env,self.trust,h)

    def test_journal_tampering_and_truncation(self):
        env,h=self.fixture();bad=deepcopy(env);bad["events"][1]["action"]="ACCESS_GRANTED"
        with self.assertRaises(ValueError):verify(bad,self.trust,h)
        bad=deepcopy(env);bad["events"].pop(1)
        with self.assertRaises(ValueError):verify(bad,self.trust,h)
        bad=deepcopy(env);bad["events"][1]["at"]="2025-01-01T00:00:00+00:00"
        with self.assertRaises(ValueError):verify(bad,self.trust,h)

    def test_scope_and_distinct_keys(self):
        env,h=self.fixture()
        t=dict(self.trust,protocol_sha256="d"*64)
        with self.assertRaises(PermissionError):verify(env,t,h)
        t=dict(self.trust,reviewer_key=self.trust["custodian_key"])
        with self.assertRaises(ValueError):verify(env,t,h)
        env["commitment"]["release_authorized"]=True
        with self.assertRaises(ValueError):verify(env,self.trust,h)
