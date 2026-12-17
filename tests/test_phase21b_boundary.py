"""Phase 21B static guards run in the existing foundation suite.

Set QE21B_LIVE=1 only on a disposable Linux environment with libseccomp
and unprivileged user namespaces to add the actual kernel fixture.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from deployment import phase21b_boundary as b

COMMIT="9c732032a0bf21da95e45b2df163842e36a8253a"

class BoundaryProposalTests(unittest.TestCase):
    def test_exact_roles_and_edges(self):
        self.assertEqual(len(b.ROLES),9)
        self.assertEqual(len(set(b.ROLES.values())),9)
        self.assertEqual(b.ROLES["broker"],11009)
        self.assertEqual(b.ROLES["openbao"],11010)
        self.assertNotIn(11008,b.ROLES.values())
        self.assertEqual(set(b.EDGES),{("orchestrator","gateway"),("gateway","ledger"),
            ("dashboard","ledger"),("gateway","broker"),("custodian","broker"),
            ("auditor","broker"),("broker","openbao")})
        self.assertEqual(b.neighbors("recovery"),set())

    def test_policy_matrix_authority_and_no_endpoints(self):
        plan=json.loads(b.documents(COMMIT)["boundary-plan.json"])
        self.assertEqual(len(plan["flow_matrix"]),72)
        self.assertEqual(sum(r["proposed"]=="ALLOW" for r in plan["flow_matrix"]),7)
        self.assertEqual(sum(r["proposed"]=="DENY" for r in plan["flow_matrix"]),65)
        self.assertEqual({k:plan[k] for k in b.AUTHORITY},b.AUTHORITY)
        self.assertTrue(all(r["external_egress"]=="DENY" and r["host"] is None and
                            r["credential_reference"] is None for r in plan["roles"].values()))
        self.assertFalse(plan["apply_supported"])
        self.assertFalse(plan["application_units_configured"])
        self.assertIsNone(plan["provider_endpoint"])

    def test_probe_units_default_deny(self):
        units=[v.decode() for k,v in b.documents(COMMIT).items() if k.endswith(".service")]
        self.assertEqual(len(units),9)
        for u in units:
            for directive in ("PrivateNetwork=yes","IPAddressDeny=any","SocketBindDeny=any",
                              "NoNewPrivileges=yes","CapabilityBoundingSet=","AmbientCapabilities=",
                              "SystemCallFilter=~@network-io","ProtectSystem=strict"):
                self.assertIn(directive+"\n",u)
            self.assertNotIn("[Install]",u)
            self.assertIn("unit-probe ",u)

    def test_firewall_proposed_only(self):
        rules=b.nft_proposal()
        self.assertEqual(rules.count("policy drop;"),3)
        self.assertEqual(rules.count("meta skuid"),7)
        self.assertNotIn("flush ruleset",rules)
        self.assertNotIn("udp",rules)
        for source,target in b.EDGES:
            self.assertIn(f'meta skuid {b.ROLES[source]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {b.PORTS[target]} ct state new accept',rules)
        self.assertEqual(rules.count("ct state new accept"),8)

    def test_reproduce_and_reject_wrong_commit(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/"a"; z=Path(td)/"z"
            first=b.prepare(a,COMMIT); second=b.prepare(z,COMMIT)
            self.assertEqual(first,second)
            self.assertEqual(first["verified_files"],12)
            self.assertEqual(b.verify(a,COMMIT,first["manifest_sha256"]),first)
            with self.assertRaises(ValueError):b.verify(a,"0"*40,first["manifest_sha256"])
            with self.assertRaises(ValueError):b.verify(a,COMMIT,"0"*64)
            with self.assertRaises(FileExistsError):b.prepare(a,COMMIT)

    def test_self_resealed_tampered_config_denied(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"proposal"; b.prepare(p,COMMIT)
            target=p/"qe21-gateway.service"
            target.write_text(target.read_text().replace("IPAddressDeny=any","IPAddressAllow=any"))
            files={x.name:x.read_bytes() for x in p.iterdir() if x.name!="SHA256SUMS"}
            manifest=b.expected_manifest(files)
            (p/"SHA256SUMS").write_bytes(manifest)
            with self.assertRaises(ValueError):b.verify(p,COMMIT,b.sha(manifest))

    def test_extra_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/"proposal"; r=b.prepare(root,COMMIT)
            (root/"extra").touch()
            with self.assertRaises(ValueError):b.verify(root,COMMIT,r["manifest_sha256"])
            (root/"extra").unlink()
            target=root/"qe21-gateway.service"; other=Path(td)/"other"
            other.write_bytes(target.read_bytes());target.unlink();target.symlink_to(other)
            with self.assertRaises(ValueError):b.verify(root,COMMIT,r["manifest_sha256"])

    def test_unknown_role_and_undeclared_fd_denied(self):
        with self.assertRaises(ValueError):b.worker("unknown",{})
        with self.assertRaises(ValueError):b.worker("recovery",{"openbao":42})
        with self.assertRaises(ValueError):b.worker("gateway",{"broker":42})

    def test_invalid_candidate(self):
        for val in ("latest","A"*40,"0"*39,None):
            with self.assertRaises(ValueError):b.documents(val)

    def test_no_fallback_if_namespace_creation_fails(self):
        with mock.patch.object(b.subprocess,"run",side_effect=subprocess.CalledProcessError(1,"unshare")) as run:
            with self.assertRaises(subprocess.CalledProcessError):b.qualify(COMMIT)
            self.assertEqual(run.call_count,1)

    def test_apply_exit_denied(self):
        r=subprocess.run([sys.executable,"-I",str(Path(b.__file__).resolve()),"apply"],
                         capture_output=True,text=True)
        self.assertEqual(r.returncode,3)
        self.assertIn("DENIED",r.stderr)

    @unittest.skipUnless(os.environ.get("QE21B_LIVE")=="1","requires disposable Linux namespace and libseccomp")
    def test_actual_kernel_fixture(self):
        result=b.qualify(COMMIT)
        self.assertEqual(result["successful_bidirectional_exchanges"],7)
        self.assertEqual(result["kernel_denial_probes"],108)
        self.assertTrue(result["namespace"]["new_network_namespace"])
        self.assertEqual(result["namespace"]["interfaces"],["lo"])
        self.assertFalse(result["host_firewall_qualified"])
        self.assertFalse(result["distinct_os_uid_tested"])
        for r in result["workers"].values():
            self.assertEqual(set(r["denials"].values()),{"EPERM"})
            self.assertEqual(r["capabilities"],{"effective":0,"permitted":0,"inheritable":0,"ambient":0,"bounding":0,"no_new_privs":True})

if __name__=="__main__":unittest.main()
