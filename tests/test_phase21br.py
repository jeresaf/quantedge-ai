"""No skipped tests: static privileged-harness guards and real offline OpenSSL."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from deployment import phase21b_boundary as b
from deployment import phase21b_host_fixture as h
from deployment import phase21b_renewal as r

COMMIT="52060e05636ae18b7fd952a3fea43e3712803b36"

class HostFixtureGuards(unittest.TestCase):
    def test_explicit_disposable_attestation(self):
        with mock.patch.object(h,"preflight") as probe:
            with self.assertRaises(ValueError):h.require_vm("production")
            probe.assert_not_called()

    def test_unready_host_refuses_execution(self):
        with mock.patch.object(h,"preflight",return_value={"ready":False}):
            with mock.patch.object(h,"run") as run:
                with self.assertRaises(ValueError):h.firewall_inner(h.ATTEST)
                run.assert_not_called()

    def test_no_nft_if_new_namespace_fails(self):
        with mock.patch.object(h,"require_vm",return_value={"nft":"/usr/sbin/nft"}):
            with mock.patch.object(b,"new_loopback_namespace",side_effect=ValueError("namespace denied")):
                with mock.patch.object(h,"run") as run:
                    with self.assertRaises(ValueError):h.firewall_inner(h.ATTEST)
                    run.assert_not_called()

    def test_all_roles_listen_only_seven_new_flows(self):
        self.assertEqual(set(h.PORTS),set(b.ROLES))
        self.assertEqual(len(set(h.PORTS.values())),9)
        rules=h.nft_rules()
        self.assertEqual(rules.count("policy drop;"),3)
        self.assertEqual(rules.count("meta skuid"),7)
        self.assertEqual(rules.count("counter accept comment"),7)
        self.assertIn('counter drop comment "denied-new-or-other"',rules)
        self.assertNotIn("flush ruleset",rules)
        for a,c in b.EDGES:
            self.assertIn(f'meta skuid {b.ROLES[a]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {h.PORTS[c]}',rules)

    def test_counter_evidence_requires_every_grant_and_denial(self):
        labels={"grant-"+a+"-"+c:1 for a,c in b.EDGES}
        labels["denied-new-or-other"]=65
        def doc(values):
            return {"nftables":[{"rule":{"family":"inet","table":"qe21b_runtime","chain":"output",
                "comment":k,"expr":[{"counter":{"packets":v,"bytes":64*v}}]}} for k,v in values.items()]}
        self.assertEqual(h.parse_counters(doc(labels)),labels)
        with self.assertRaises(ValueError):h.parse_counters(doc(dict(labels,**{"denied-new-or-other":64})))
        bad=labels.copy();bad.pop(next(iter(labels)))
        with self.assertRaises(ValueError):h.parse_counters(doc(bad))

    def test_worker_command_drops_capabilities(self):
        argv=h.as_role("/usr/bin/setpriv","gateway",h.CLIENT,["11002","{}"])
        for arg in ("--reuid=11002","--regid=11002","--clear-groups","--bounding-set=-all",
                    "--inh-caps=-all","--ambient-caps=-all","--no-new-privs"):
            self.assertIn(arg,argv)

    def test_preflight_scope_non_authorizing(self):
        p=h.preflight()
        self.assertFalse(p["host_firewall_applied"])
        self.assertEqual({k:p[k] for k in b.AUTHORITY},b.AUTHORITY)

class RenewalTests(unittest.TestCase):
    def test_actual_offline_rotation_and_faults(self):
        report=r.qualify(COMMIT)
        self.assertEqual(report["case_count"],37)
        self.assertEqual(len(set(report["cases"])),37)
        self.assertTrue(report["actual_openssl_issuance"])
        self.assertTrue(report["signed_crl_validation"])
        self.assertFalse(report["actual_openbao_bearer_rotation"])
        self.assertFalse(report["persistent_scheduler_deployed"])
        self.assertEqual({k:report[k] for k in b.AUTHORITY},b.AUTHORITY)
        self.assertEqual(report["sha256"],b.sha(b.canonical({k:v for k,v in report.items() if k!="sha256"})))

    def test_controller_rejects_public_directory_and_bad_clock(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"public";p.mkdir(mode=0o700);p.chmod(0o755)
            self.assertEqual(p.stat().st_mode&0o777,0o755)
            with self.assertRaises(ValueError):r.Controller(p)
        for v in (True,-1,1.5,"1"):
            with self.assertRaises(ValueError):r.stamp(v)

if __name__=="__main__":unittest.main()
