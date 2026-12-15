from datetime import datetime,timedelta,timezone
from pathlib import Path
import json
import subprocess
from tempfile import TemporaryDirectory
import unittest
from deployment.d13_admission_review import GATES,ROLES,statement,message,verify,validate_plan
from deployment.r9_recovery_witness import sha,record_once
from quantedge.signed_budget import OPENSSL,DER_PREFIX
from quantedge.admission import require_open,AdmissionBlocked
from quantedge.experiment_registry import canonical

AT=datetime(2026,1,1,tzinfo=timezone.utc)

class D9ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.keys=Path(tmp.name);cls.public={}
        for role in ROLES:
            key=cls.keys/(role+".pem")
            subprocess.run([OPENSSL,"genpkey","-algorithm","ED25519","-out",str(key)],
                           check=True,capture_output=True)
            pub=subprocess.check_output([OPENSSL,"pkey","-in",str(key),"-pubout","-outform","DER"])
            if len(pub)!=44 or not pub.startswith(DER_PREFIX):
                raise RuntimeError("unexpected Ed25519 public key")
            cls.public[role]=pub[len(DER_PREFIX):].hex()

    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.p={"schema":1,"classification":"INDEPENDENT_REVIEW_PLAN_ONLY",
                "challenge":"c"*64,"candidate_commit":"a"*40,"runtime_manifest_sha256":"b"*64,
                "protocol_sha256":"d"*64,"not_before":AT.isoformat(),
                "expires":(AT+timedelta(days=1)).isoformat(),"reviewer_keys":dict(self.public),
                "evidence_sha256":{}}
        for gate in GATES:
            raw=canonical({"classification":"REVIEW_METADATA_ONLY","gate":gate,"candidate_commit":"a"*40,
                           "review_summary":"Fabricated review metadata only","release_authorized":False}).encode()
            (self.root/(gate+".json")).write_bytes(raw);self.p["evidence_sha256"][gate]=sha(raw)
        self.write_plan()
        self.write_claims()

    def write_plan(self):
        raw=canonical(self.p).encode();(self.root/"plan.json").write_bytes(raw);self.pin=sha(raw)

    def write_claims(self,blocked=None):
        claims={}
        with TemporaryDirectory() as d:
            msg=Path(d)/"message"
            for gate,role in GATES.items():
                s=statement(self.p,self.pin,gate,"BLOCKED" if gate==blocked else "SUPPORTED_CLAIM")
                msg.write_bytes(message(s))
                sig=subprocess.check_output([OPENSSL,"pkeyutl","-sign","-inkey",str(self.keys/(role+".pem")),
                                            "-rawin","-in",str(msg)]).hex()
                claims[gate]={"statement":s,"signature":sig}
        (self.root/"claims.json").write_text(canonical(claims))
        return claims

    def test_all_signed_claims_still_block_admission(self):
        r=verify(self.root,self.pin,AT)
        self.assertEqual(r["verified_signatures"],9)
        self.assertEqual(r["distinct_reviewer_keys"],len(ROLES))
        self.assertEqual(r["blocked_claims"],[])
        self.assertEqual(len(r["outstanding_blockers"]),9)
        self.assertEqual(r["actual_gate_closure"],"NOT_ESTABLISHED")
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["research_admission"])
        self.assertEqual(r["new_attempts_authorized"],0)
        with self.assertRaises(AdmissionBlocked):require_open()

    def test_blocked_claim_preserved_and_local_replay_denied(self):
        gate=next(iter(GATES));self.write_claims(blocked=gate)
        r=verify(self.root,self.pin,AT)
        self.assertEqual(r["blocked_claims"],[gate])
        with TemporaryDirectory() as d:
            record_once(d,r)
            with self.assertRaises(FileExistsError):record_once(d,r)

    def test_evidence_mutation_and_extra_files_denied(self):
        gate=next(iter(GATES));p=self.root/(gate+".json");raw=p.read_bytes()
        p.write_bytes(raw+b" ")
        with self.assertRaisesRegex(ValueError,"evidence digest"):verify(self.root,self.pin,AT)
        p.write_bytes(raw);(self.root/"extra").touch()
        with self.assertRaisesRegex(ValueError,"file inventory"):verify(self.root,self.pin,AT)

    def test_signature_substitution_and_scope_change_denied(self):
        claims=self.write_claims();g=next(iter(GATES))
        other=next(k for k in GATES if GATES[k]!=GATES[g])
        claims[g]["signature"]=claims[other]["signature"]
        (self.root/"claims.json").write_text(canonical(claims))
        with self.assertRaises(PermissionError):verify(self.root,self.pin,AT)
        claims=self.write_claims();claims[g]["statement"]["release_authorized"]=True
        (self.root/"claims.json").write_text(canonical(claims))
        with self.assertRaisesRegex(ValueError,"scope mismatch"):verify(self.root,self.pin,AT)

    def test_plan_pin_expiry_and_reviewer_key_reuse_denied(self):
        with self.assertRaisesRegex(ValueError,"pin mismatch"):verify(self.root,"0"*64,AT)
        with self.assertRaisesRegex(ValueError,"inactive"):verify(self.root,self.pin,AT+timedelta(days=1))
        self.p["reviewer_keys"][ROLES[0]]=self.p["reviewer_keys"][ROLES[1]]
        self.write_plan()
        with self.assertRaisesRegex(ValueError,"distinct reviewer keys"):
            validate_plan((self.root/"plan.json").read_bytes(),self.pin,AT)

    def test_missing_claim_denied(self):
        claims=self.write_claims();claims.pop(next(iter(GATES)))
        (self.root/"claims.json").write_text(canonical(claims))
        with self.assertRaisesRegex(ValueError,"inventory"):verify(self.root,self.pin,AT)
