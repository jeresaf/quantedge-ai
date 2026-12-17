"""Offline C3 gate and evidence regression tests (actual TLS is separate)."""
import copy
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from deployment import phase21b_boundary as b
from deployment import phase21c3_gate as g
from deployment import phase21c3_evidence as e
from deployment import phase21c3_live as live

COMMIT="a"*40

def binding(n):
    return {**{k:b.sha((k+str(n)).encode()) for k in g.KEYS},
            "cert_expires":2000,"crl_expires":1800,"token_expires":1600}
def plan(n):return {k:binding(n)[k] for k in g.KEYS[:3]}

class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.clock=mock.patch.object(g,"clock",return_value=1000);self.now=self.clock.start();self.addCleanup(self.clock.stop)
        self.gate=g.Gate.create(Path(self.tmp.name)/"gate",binding(1))

    def allowed(self,expected=None):
        with self.gate.admission(expected) as value:return value is not None

    def test_ordered_forward_only_cutover_and_failed_install(self):
        self.assertTrue(self.allowed(binding(1)))
        self.assertFalse(self.gate.begin_due(0))
        self.assertTrue(self.gate.begin_due(600))
        self.assertFalse(self.allowed())
        with self.assertRaises(ValueError):self.gate.begin_due(86400)
        with self.assertRaises(ValueError):self.gate.mark_revoked()
        with self.assertRaises(ValueError):self.gate.issue(plan(1))
        self.gate.issue(plan(2));self.assertFalse(self.allowed())
        with self.assertRaises(ValueError):self.gate.validate(binding(2))
        self.gate.mark_revoked()
        with self.assertRaises(ValueError):self.gate.validate(dict(binding(2),front_pin=binding(1)["front_pin"]))
        self.gate.validate(binding(2))
        with self.assertRaises(RuntimeError):self.gate.activate(mock.Mock(side_effect=RuntimeError("fail")))
        self.assertFalse(self.allowed())
        self.assertEqual(g.Gate(self.gate.root).snapshot()["phase"],"VALIDATED")
        installed=[];self.gate.activate(installed.append)
        self.assertEqual(installed,[binding(2)])
        self.assertTrue(self.allowed(binding(2)));self.assertFalse(self.allowed(binding(1)))
        with self.assertRaises(ValueError):self.gate.activate(installed.append)

    def test_validity_deadline_rollback_and_wrong_binding(self):
        self.assertFalse(self.allowed(binding(2)))
        for now in (999,1600,1800,2000):
            self.now.return_value=now;self.assertFalse(self.allowed())
        self.now.return_value=1000;self.assertTrue(self.allowed())

    def test_malformed_journal_and_missing_lock_denied(self):
        raw=self.gate.path.read_bytes()
        self.gate.path.write_bytes(b'{"phase":"ACTIVE","phase":"LOCKED"}\n')
        self.assertFalse(self.allowed())
        self.gate.path.write_bytes(raw);self.assertTrue(self.allowed())
        self.gate.lock_path.unlink();self.assertFalse(self.allowed())

    def test_reseal_expanded_or_reused_binding_denied(self):
        baseline=self.gate.snapshot()
        for altered in (dict(baseline,unexpected=True),dict(baseline,phase="ISSUED",planned=plan(1)),
                        dict(baseline,active=dict(binding(1),token_digest=True))):
            self.gate.write(altered);self.assertFalse(self.allowed())
        self.gate.write(baseline);self.assertTrue(self.allowed())

    def test_read_lock_serializes_cutover_with_active_handler(self):
        started=threading.Event();done=threading.Event();result=[]
        def writer():
            started.set()
            try:result.append(self.gate.begin_due(600))
            finally:done.set()
        with self.gate.admission(binding(1)) as admitted:
            self.assertIsNotNone(admitted)
            thread=threading.Thread(target=writer);thread.start();self.assertTrue(started.wait(2))
            self.assertFalse(done.wait(.05))
        thread.join(2);self.assertFalse(thread.is_alive())
        self.assertEqual(result,[True]);self.assertFalse(self.allowed())

    def test_expired_replacement_cannot_activate(self):
        self.gate.begin_due(600);self.gate.issue(plan(2));self.gate.mark_revoked()
        self.gate.validate(binding(2));self.now.return_value=1600
        with self.assertRaises(ValueError):self.gate.activate(lambda _:None)
        self.assertFalse(self.allowed())

    def test_duplicate_json_and_noncanonical_denied(self):
        for raw in (b'{"a":1,"a":1}\n',b'{"a": 1}\n'):
            with self.assertRaises(ValueError):g.strict(raw)

class EvidenceTests(unittest.TestCase):
    def local(self):
        files=e.source_receipt(COMMIT)["files"]
        return b.seal({"classification":"PHASE21C3_LIVE_LOOPBACK_TLS_ROTATION_FIXTURE_ONLY","candidate_commit":COMMIT,
                       "case_count":len(live.CASES),"cases":list(live.CASES),"actual_tls13_mtls":True,"actual_signed_crl":True,
                       "actual_abrupt_child_exits":2,"actual_listener_restarts":2,"same_uid":True,
                       "actual_openbao_token_revocation":False,"synthetic_backend_token_only":True,
                       "production_scheduler_deployed":False,"independent_execution_attestation":False,
                       "source_sha256":files["deployment/phase21c3_live.py"],"gate_sha256":files["deployment/phase21c3_gate.py"],**b.AUTHORITY})

    def test_local_report_scope_and_resealed_claims(self):
        files=e.source_receipt(COMMIT)["files"];baseline=self.local();e.local_report(baseline,COMMIT,files)
        for key,value in (("actual_openbao_token_revocation",True),("production_admission",True),("case_count",18),
                          ("cases",[live.CASES[0]]*len(live.CASES)),("candidate_commit","b"*40),("gate_sha256","0"*64)):
            r={k:v for k,v in baseline.items() if k!="sha256"};r[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):e.local_report(b.seal(r),COMMIT,files)

    def test_hosted_nested_report_exact_cases(self):
        files=e.source_receipt(COMMIT)["files"]
        rows=[{"case":name,**({"http_status":v[0]} if isinstance(v,tuple) else {v:True})} for name,v in e.HOSTED_CASES]
        r={"classification":"PHASE21C3_REAL_OPENBAO_LIVE_ROTATION_FIXTURE_ONLY","case_count":len(rows),
           "cases":rows,"actual_openbao_token_revocation":True,"actual_signed_crl_reload":True,
           "actual_broker_forward_only_recovery":True,"actual_abrupt_journal_child_exits":2,
           "native_bearer_survived_crl_observed":True,"same_uid":True,"distinct_uid_reload":"NOT_TESTED",
           "production_scheduler_deployed":False,"independent_execution_attestation":False,
           "source_sha256":files["deployment/phase21c3_openbao.py"],"gate_sha256":files["deployment/phase21c3_gate.py"],**b.AUTHORITY}
        e.hosted_nested(b.seal(r))
        for change in ("case","duplicate","native","scope"):
            alt=copy.deepcopy(r)
            if change=="case":alt["cases"][-1]["http_status"]=200
            elif change=="duplicate":alt["cases"][-1]=alt["cases"][0]
            elif change=="native":alt["native_bearer_survived_crl_observed"]=False
            else:alt["distinct_uid_reload"]="PASS"
            with self.assertRaises(ValueError):e.hosted_nested(b.seal(alt))

    def test_pin_verifier_never_grants_admission(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"synthetic-schema-only.json";raw=b.encoded(self.local());p.write_bytes(raw)
            sp=b.sha(b.encoded(e.source_receipt(COMMIT)));rp=b.sha(raw)
            result=e.verify(COMMIT,sp,p,rp)
            self.assertEqual(result["hosted_openbao_report"],"NOT_SUPPLIED")
            self.assertFalse(result["production_admission"])
            for badsp,badrp in (("0"*64,rp),(sp,"0"*64)):
                with self.assertRaises(ValueError):e.verify(COMMIT,badsp,p,badrp)
            with self.assertRaises(ValueError):e.verify(COMMIT,sp,p,rp,hosted_pin="0"*64)

    def test_admit_denied(self):
        for module in ("deployment.phase21c3_gate","deployment.phase21c3_live","deployment.phase21c3_evidence"):
            r=subprocess.run([sys.executable,"-m",module,"admit"],capture_output=True)
            self.assertEqual(r.returncode,3)

if __name__=="__main__":unittest.main()
