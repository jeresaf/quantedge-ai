"""Local contract regressions; no physical owner VM acceptance."""
import copy
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as ops
from deployment import phase21c13_authority as a
from deployment import phase21c16_network as x
from deployment import phase21c18_recovery as cold
from deployment import phase21c18_owner as owner

PIN=b.sha(b"fixture network")
CP=b.sha(b"fixture checkpoint")
COMMIT="1"*40

class ColdTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.src=self.root/"source";self.src.mkdir()
        (self.src/"nested").mkdir()
        (self.src/"nested/state").write_bytes(b"fixture state")
        (self.src/"empty").write_bytes(b"")
        self.backup=self.root/"backup"
    def capture(self):
        return cold.capture(self.src,self.backup,"native","current",PIN,CP)
    def stage(self,row,**kwargs):
        return cold.stage(self.backup,self.root/"stage",kwargs.get("role","native"),kwargs.get("label","current"),
                          kwargs.get("network",PIN),kwargs.get("checkpoint",CP),kwargs.get("manifest",row["manifest_pin"]))
    def test_exact_stage_and_source_untouched(self):
        row=self.capture();self.assertEqual(row["files"],2)
        self.assertEqual(self.stage(row),row)
        self.assertEqual(cold.inventory(self.root/"stage"),cold.inventory(self.src))
        self.assertEqual((self.root/"stage/nested/state").stat().st_mode&0o777,0o600)
        self.assertEqual((self.root/"stage/nested").stat().st_mode&0o777,0o700)
    def test_binding_mismatch(self):
        row=self.capture()
        for kw in ({"role":"floor"},{"label":"stale"},{"network":CP},{"checkpoint":PIN},{"manifest":PIN}):
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.stage(row,**kw)
            self.assertFalse((self.root/"stage").exists())
    def test_corrupt_backup(self):
        row=self.capture();(self.backup/"tree/nested/state").write_bytes(b"changed")
        with self.assertRaises(ValueError):self.stage(row)
        self.assertFalse((self.root/"stage").exists())
    def test_extra_backup_members(self):
        row=self.capture();(self.backup/"extra").touch()
        with self.assertRaises(ValueError):self.stage(row)
    def test_no_overwrite(self):
        row=self.capture();(self.root/"stage").mkdir()
        (self.root/"stage/original").write_bytes(b"retain")
        with self.assertRaises(ValueError):self.stage(row)
        with self.assertRaises(ValueError):self.capture()
        self.assertEqual((self.root/"stage/original").read_bytes(),b"retain")
    def test_symlink_and_hardlink_rejected(self):
        (self.src/"link").symlink_to(self.src/"nested/state")
        with self.assertRaises(OSError):self.capture()
        (self.src/"link").unlink();os.link(self.src/"nested/state",self.src/"link")
        with self.assertRaises(ValueError):self.capture()
    def test_empty_tree_and_unsafe_paths(self):
        empty=self.root/"blank";empty.mkdir()
        with self.assertRaises(ValueError):cold.inventory(empty)
        for p in ("/absolute","../outside","nested//file",".","a/./b","a/../b","bad name"):
            with self.subTest(p=p),self.assertRaises(ValueError):cold.relpath(p)
    def test_file_bound(self):
        with patch.object(cold,"MAX_FILE",5),self.assertRaises(ValueError):self.capture()

class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.keys=self.root/"keys";self.keys.mkdir()
        self.sign={};pins={}
        for role in owner.SIGNERS:
            k=self.root/role;k.mkdir(mode=0o700);ops.keypair(k)
            pub=self.keys/(role+".pem");shutil.copyfile(k/"public.pem",pub)
            pins[role]=b.sha(pub.read_bytes());self.sign[role]=k
        self.tr={"classification":owner.TRUST_CLASS,"candidate":COMMIT,"network_pin":PIN,
                 "challenge":"2"*32,"signers":pins}
        self.trust=self.root/"trust.json";self.write_trust()
        self.bundle=self.root/"bundle";self.bundle.mkdir()
        self.network={"scope":x.OWNER,"nodes":{role:{"host_pin":b.sha(role.encode())} for role in x.NODES}}
        (self.bundle/"network.json").write_bytes(b.encoded(self.network))
        self.att=self.root/"attestations";self.att.mkdir()
        self.pp=b.sha(b"fixture protocol")
    def write_trust(self):
        self.trust.write_bytes(b.encoded(self.tr));self.trust_pin=a.digest(self.tr)
    def sign_nodes(self):
        for role in x.NODES:
            body=owner.node_body(self.tr,self.trust_pin,self.pp,self.network,role)
            (self.att/(role+".json")).write_bytes(b.encoded(ops.signed(self.sign[role],body)))
    def sign_review(self):
        with patch.object(owner,"trust_for_protocol",return_value=(self.tr,{"scope":x.OWNER},self.pp)):
            row=owner.sign_review(self.bundle,self.trust,self.trust_pin,self.keys,self.att,self.sign["reviewer"],owner.REVIEW_STATEMENT)
        (self.att/"reviewer.json").write_bytes(b.encoded(row))
    def verify(self):
        # Real cryptographic attestation path; isolated unit stub for the real
        # protocol verifier, which is exercised against hosted running services.
        with patch.object(owner,"trust_for_protocol",return_value=(self.tr,{"scope":x.OWNER},self.pp)):
            return owner.verify_owner(self.bundle,self.trust,self.trust_pin,self.keys,self.att)
    def test_trust_pin_and_unique_keys(self):
        self.assertEqual(len(owner.load_trust(self.trust,self.trust_pin,self.keys)[1]),6)
        with self.assertRaises(ValueError):owner.load_trust(self.trust,PIN,self.keys)
        shutil.copyfile(self.keys/"source.pem",self.keys/"reviewer.pem")
        self.tr["signers"]["reviewer"]=self.tr["signers"]["source"];self.write_trust()
        with self.assertRaises(ValueError):owner.load_trust(self.trust,self.trust_pin,self.keys)
    def test_signed_nodes_and_reviewer_not_admission(self):
        self.sign_nodes();self.sign_review();result=self.verify()
        self.assertEqual(result["node_attestations_verified"],5)
        self.assertTrue(result["reviewer_attestation_verified"])
        self.assertFalse(result["owner_vm_acceptance"])
        self.assertFalse(result["physical_independence_machine_proven"])
        self.assertFalse(result["production_admission"])
    def test_missing_or_tampered_attestation(self):
        self.sign_nodes();self.sign_review()
        path=self.att/"source.json";old=path.read_bytes();path.unlink()
        with self.assertRaises(ValueError):self.verify()
        path.write_bytes(old);row=a.read(path);row["uid"]+=1;path.write_bytes(b.encoded(row))
        with self.assertRaises(ValueError):self.verify()
    def test_new_challenge_replay_denied(self):
        self.sign_nodes();self.sign_review();self.tr["challenge"]="3"*32;self.write_trust()
        with self.assertRaises(ValueError):self.verify()
    def test_reviewer_signature_required_and_explicit_statement(self):
        self.sign_nodes()
        with self.assertRaises(ValueError):owner.sign_review(self.bundle,self.trust,self.trust_pin,self.keys,self.att,self.sign["reviewer"],"")
        self.sign_review()
        path=self.att/"reviewer.json";row=a.read(path);row["statement"]="unreviewed";path.write_bytes(b.encoded(row))
        with self.assertRaises(ValueError):self.verify()
    def test_role_private_key_mismatch(self):
        with self.assertRaises(ValueError):owner.signer(self.sign["source"],"reviewer",self.tr,self.keys)
    def test_node_requires_owner_preflight(self):
        with patch.object(owner,"trust_for_protocol",return_value=(self.tr,{},self.pp)),patch.object(x,"materials",return_value=(None,{},None,None,self.network)),patch.object(x,"preflight",side_effect=ValueError("wrong node")):
            with self.assertRaises(ValueError):owner.sign_node(self.bundle,self.trust,self.trust_pin,self.keys,self.root,"source",self.sign["source"],owner.NODE_STATEMENT,x.ATTEST)
    def test_source_inventory(self):
        self.assertIn("deployment/phase21c18_owner.py",x.source_receipt(COMMIT)["files"])

if __name__=="__main__":unittest.main()
