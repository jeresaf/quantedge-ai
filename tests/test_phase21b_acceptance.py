"""Offline consolidated gate regressions. Live fixtures are explicitly separate."""
import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from deployment import phase21b_acceptance as a
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as audit

COMMIT="a"*40

class AcceptanceTests(unittest.TestCase):
    def test_source_receipt_and_wrong_commit(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"source.json";raw=b.encoded(a.source_receipt(COMMIT));p.write_bytes(raw)
            self.assertEqual(a.verify_source(p,COMMIT,b.sha(raw))["candidate_commit"],COMMIT)
            for commit,pin in (("b"*40,b.sha(raw)),(COMMIT,"0"*64)):
                with self.assertRaises(ValueError):a.verify_source(p,commit,pin)
            altered=a.source_receipt(COMMIT)
            altered["files"]["deployment/phase21b_boundary.py"]="0"*64
            p.write_bytes(b.encoded(altered))
            with self.assertRaises(ValueError):a.verify_source(p,COMMIT,b.sha(p.read_bytes()))

    def test_exact_types_and_extra_fields(self):
        for actual in ({"n":True},{"n":1,"unexpected":False},{"n":0},{}):
            with self.assertRaises(ValueError):a.schema(actual,{"n":1})
        a.schema({"n":1},{"n":1})

    def test_duplicate_and_noncanonical_json_denied(self):
        for raw in (b'{"a":1,"a":1}\n',b'{"a": 1}\n'):
            with self.assertRaises(ValueError):audit.json_strict(raw)

    def test_manifest_exact_inventory_and_digest(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for n in a.inventory(COMMIT):
                p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(n.encode())
            before=a.manifest(root,COMMIT,False)
            (root/"SHA256SUMS").write_bytes(before)
            self.assertEqual(a.manifest(root,COMMIT,True),before)
            (root/"kernel.json").write_bytes(b"changed")
            self.assertNotEqual(a.manifest(root,COMMIT,True),before)
            (root/"extra").mkdir()
            with self.assertRaises(ValueError):a.manifest(root,COMMIT,True)
            (root/"extra").rmdir()
            p=root/"kernel.json";p.unlink();p.symlink_to(root/"renewal.json")
            with self.assertRaises(ValueError):a.manifest(root,COMMIT,True)
            p.unlink()
            with self.assertRaises(ValueError):a.manifest(root,COMMIT,True)

    def test_renewal_exact_inventory_and_authority(self):
        report={"classification":"PHASE21B_AUTOMATED_OFFLINE_RENEWAL_FIXTURE_ONLY","candidate_commit":COMMIT,
                "case_count":37,"cases":list(a.RENEWAL_CASES),"actual_openssl_issuance":True,"signed_crl_validation":True,
                "fixture_clock_injected":True,"synthetic_lease_only":True,"persistent_scheduler_deployed":False,
                "actual_openbao_bearer_rotation":False,"provider_side_revocation":"NOT_TESTED",
                "distinct_uid_reload":"NOT_TESTED","production_CA_custody":"NOT_ESTABLISHED",**b.AUTHORITY}
        a.renewal_expected(b.seal(report),COMMIT)
        for field,value in (("provider_connected",True),("actual_api_spend",False),("case_count",36),
                            ("cases",[a.RENEWAL_CASES[0]]*37),("candidate_commit","b"*40),
                            ("persistent_scheduler_deployed",True),("extra",False)):
            tampered=copy.deepcopy(report);tampered[field]=value
            with self.assertRaises(ValueError):a.renewal_expected(b.seal(tampered),COMMIT)
        invalid=b.seal(report);invalid["sha256"]="0"*64
        with self.assertRaises(ValueError):a.renewal_expected(invalid,COMMIT)

    def test_preflight_cannot_assert_qualification(self):
        report={"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","effective_uid":0,"systemd_pid1":True,
                "tools":dict.fromkeys(("systemd-run","systemctl","nft","setpriv","git"),"/usr/bin/tool"),
                "numeric_id_collisions":[],"ready":True,"host_firewall_applied":False,"configuration_applied":False,**b.AUTHORITY}
        a.preflight_expected(report)
        for field,value in (("configuration_applied",True),("host_firewall_applied",True),("effective_uid",1000),
                            ("systemd_pid1",False),("ready",False),("production_admission",True)):
            with self.assertRaises(ValueError):a.preflight_expected(dict(report,**{field:value}))

    def test_admit_unconditionally_denied(self):
        r=subprocess.run([sys.executable,"-m","deployment.phase21b_acceptance","admit"],capture_output=True)
        self.assertEqual(r.returncode,3)
        self.assertIn(b"DENIED",r.stderr)

if __name__=="__main__":unittest.main()
