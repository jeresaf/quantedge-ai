import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge import phase21_identity as q

class OperationalIdentityTests(unittest.TestCase):
    commit="1"*40
    def test_dry_run_matrix(self):
        r=q.preflight(q.plan(self.commit),self.commit)
        self.assertEqual(r["proposed_allowed"],4)
        self.assertEqual(r["proposed_denied"],486)
        self.assertEqual(r["actual_denied"],490)
        self.assertEqual(r["independent_D7"],"BLOCKED")
        self.assertEqual(r["model_calls"],0)
    def test_exact_paths_and_no_agent_secrets(self):
        p=q.plan(self.commit)
        self.assertTrue(q.intended_access(p,self.commit,"gateway",q.DATA,"read"))
        for service,path,op in (("orchestrator",q.DATA,"read"),("gateway",q.DATA+"/extra","read"),
                                ("custodian",q.DATA,"read"),("auditor",q.DATA,"read"),
                                ("gateway","auth/token/create","create"),("gateway",q.DATA,"delete")):
            self.assertFalse(q.intended_access(p,self.commit,service,path,op))
        self.assertEqual(q.actual_access("gateway",q.DATA,"read")["status"],"DENY_UNADMITTED")
    def test_resealed_policy_escalation_denied(self):
        for mutation in ("wildcard","default","egress","uid","enable"):
            p=q.plan(self.commit)
            if mutation=="wildcard":p["acl_documents"]["gateway"]["path"]["qe-provider/*"]={"capabilities":["read"]}
            elif mutation=="default":p["secret_manager"]["token_default_policy"]=True
            elif mutation=="egress":p["services"]["orchestrator"]["external_egress"]=["any"]
            elif mutation=="uid":p["services"]["gateway"]["proposed_uid"]=11001
            else:p["secret_manager"]["live_access_enabled"]=True
            p=q.seal({k:v for k,v in p.items() if k!="sha256"})
            with self.assertRaises(ValueError):q.validate(p,self.commit)
    def test_candidate_binding(self):
        with self.assertRaises(ValueError):q.validate(q.plan(self.commit),"2"*40)
    def test_bundle_roundtrip_and_tamper(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"bundle";r=q.create(p,self.commit);pin=r["manifest_sha256"]
            self.assertEqual(r["verified_files"],5)
            self.assertEqual(r,q.verify(p,self.commit,pin))
            with self.assertRaises(FileExistsError):q.create(p,self.commit)
            (p/"proposed-gateway.json").write_text("{}")
            with self.assertRaises(ValueError):q.verify(p,self.commit,pin)
    def test_resealed_bundle_denied(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"bundle";q.create(p,self.commit)
            (p/"proposed-gateway.json").write_text("{}")
            lines="".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in sorted(p.iterdir()) if f.name!="SHA256SUMS")
            (p/"SHA256SUMS").write_text(lines)
            with self.assertRaises(ValueError):q.verify(p,self.commit,hashlib.sha256(lines.encode()).hexdigest())
    def test_symlink_artifact_denied(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"bundle";r=q.create(p,self.commit)
            f=p/"plan.json";copy=Path(t)/"copy";copy.write_bytes(f.read_bytes());f.unlink();f.symlink_to(copy)
            with self.assertRaises(ValueError):q.verify(p,self.commit,r["manifest_sha256"])
