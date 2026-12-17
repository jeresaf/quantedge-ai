"""Offline guard, network policy, and synthetic report structure tests only."""
import copy
import io
import json
import tarfile
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from deployment import phase21b_boundary as b
from deployment import phase21c1_vm_acceptance as c1
from deployment import phase21c2_integrated_acceptance as c2
from deployment import phase21c2_network as n

COMMIT="a"*40

def net_report():
    rows=[{"source":s,"target":t,"outcome":"CONNECTED" if (s,t) in n.GRANTS else "CONNECT_TIMEOUT","counter_delta":1}
          for s in n.SOURCES for t in n.TARGETS]
    return {"classification":"PHASE21C2_PRIVATE_NAMESPACE_APPLICATION_NETWORK_FIXTURE_ONLY",
            "rules_sha256":b.sha(n.rules().encode()),"matrix":rows,"allowed":4,"denied":18,
            "packet_counters":{**{k:5 for k in n.LABELS},n.DENY:18},
            "application_case_statuses":dict(n.APP_CASES),"actual_application_case_count":8,
            "same_running_broker_and_openbao":True,"root_authority_revoked_before_policy":True,
            "host_firewall_applied":False,"external_egress_tested":False,
            "systemd_application_units_deployed":False,"namespace_created_by_collector":True}

def runtime():
    return {**copy.deepcopy(c2.BASE_RUNTIME),"candidate_commit":COMMIT,
            **c2.BASE_AUDIT_MIN,"classification":"PHASE21C2_INTEGRATED_DISTINCT_UID_MTLS_OPENBAO_NETWORK_FIXTURE_ONLY",
            "case_count":61,"cases":copy.deepcopy(c2.BASE_CASES)+[{"case":k,"http_status":v} for k,v in n.APP_CASES.items()],
            "integrated_network":net_report()}

class NetworkTests(unittest.TestCase):
    def test_policy_default_deny_only_four_source_port_grants(self):
        rules=n.rules()
        self.assertEqual(rules.count("policy drop;"),3)
        self.assertEqual(rules.count("meta skuid"),4)
        self.assertEqual(rules.count("counter accept comment"),4)
        self.assertNotIn("flush ruleset",rules)
        for s,t in n.GRANTS:self.assertIn(f'meta skuid {n.IDS[s]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {n.TARGETS[t]}',rules)
        self.assertNotIn("skuid 0 ",rules)

    def test_tcp_probe_only_loopback_and_timeout_not_refusal(self):
        sock=mock.MagicMock()
        with mock.patch.object(n.socket,"socket",return_value=sock):
            actual=sock.__enter__.return_value
            self.assertEqual(n.probe("broker"),"CONNECTED")
            actual.connect.assert_called_once_with(("127.0.0.1",18201))
            actual.connect.side_effect=TimeoutError
            self.assertEqual(n.probe("openbao"),"CONNECT_TIMEOUT")
            actual.connect.side_effect=ConnectionRefusedError
            with self.assertRaises(ConnectionRefusedError):n.probe("openbao")
            with self.assertRaises(ValueError):n.probe("127.0.0.1:80")

    def test_guard_refuses_nft_if_namespace_unproven(self):
        with mock.patch.object(n,"namespace_guard",side_effect=ValueError("same namespace")),mock.patch.object(n.subprocess,"run") as r:
            with self.assertRaises(ValueError):n.Boundary("net:[1]","net:[1]")
            r.assert_not_called()

    def test_existing_tables_are_not_flushed_or_changed(self):
        boundary=object.__new__(n.Boundary);boundary.applied=False
        with mock.patch.object(boundary,"run",return_value=b"table inet existing\n") as run:
            with self.assertRaises(ValueError):boundary.apply()
            run.assert_called_once_with(["list","tables"])

    def test_nft_counters_exact_inventory_and_integer(self):
        def doc(v):
            return {"nftables":[{"rule":{"family":"inet","table":n.TABLE,"chain":"output","comment":k,
                "expr":[{"counter":{"packets":x}}]}} for k,x in v.items()]}
        v=dict.fromkeys(n.LABELS,1);self.assertEqual(n.counters(doc(v)),v)
        for bad in (dict(v,extra=0),dict(v,**{n.DENY:True}),dict(v,**{n.DENY:-1})):
            with self.assertRaises(ValueError):n.counters(doc(bad))
        v.pop(n.DENY)
        with self.assertRaises(ValueError):n.counters(doc(v))

    def test_each_result_requires_matching_counter_delta(self):
        before=dict.fromkeys(n.LABELS,0)
        for s,t,outcome,k in (("gateway","broker","CONNECTED","grant-gateway-broker"),("supervisor","openbao","CONNECT_TIMEOUT",n.DENY)):
            self.assertEqual(n.check_delta(before,dict(before,**{k:1}),s,t,outcome),1)
            with self.assertRaises(ValueError):n.check_delta(before,before,s,t,outcome)
            with self.assertRaises(ValueError):n.check_delta(before,dict(before,**{k:1}),s,t,"REFUSED")

    def test_mocked_network_exercise_covers_same_listener_operations(self):
        # Control-flow only, no nft, no Bao, no fixture result saved.
        boundary=object.__new__(n.Boundary);boundary.applied=False
        observed=dict.fromkeys(n.LABELS,0);calls=[];v2="fabricated-v2";state={"fixture":v2,"version":2}
        def attempt(source,target):
            ok=(source,target) in n.GRANTS
            observed["grant-"+source+"-"+target if ok else n.DENY]+=1
            return "CONNECTED" if ok else "CONNECT_TIMEOUT"
        def query(source,mode,target):
            self.assertEqual(mode,"network")
            return {"identity":{"uid":n.IDS[source]},"outcome":attempt(source,target)}
        def request(name,role,method,path,expected,body=None,headers=None):
            calls.append((name,expected))
            if name=="post_policy_custodian_rotate":
                self.assertEqual(body["cas"],2);state.update(fixture=body["fixture"],version=3);return {"version":3}
            if expected==403:return {"error":"denied"}
            if expected==400:return {"error":"upstream denied"}
            if name=="post_policy_auditor_metadata":return {"version":3}
            return dict(state)
        processes={role:mock.Mock(poll=mock.Mock(return_value=None)) for role in n.IDS}
        with mock.patch.object(boundary,"apply"),mock.patch.object(boundary,"snapshot",side_effect=lambda:dict(observed)),mock.patch.object(n,"probe",side_effect=lambda target:attempt("supervisor",target)):
            report,v3=boundary.exercise(query,request,processes,n.IDS,v2)
            self.assertEqual(len(report["matrix"]),22)
            self.assertEqual(dict(calls),n.APP_CASES)
            self.assertEqual(state["fixture"],v3)
            n.verify_report(report)

    def test_network_report_rejects_semantic_forgery(self):
        n.verify_report(net_report())
        for change in ("duplicate","missing","refused","wrong_grant","delta","counter","extra","root","app","systemd","host","rules"):
            r=net_report()
            if change=="duplicate":r["matrix"][1]=dict(r["matrix"][0])
            elif change=="missing":r["matrix"].pop()
            elif change=="refused":r["matrix"][0]["outcome"]="REFUSED"
            elif change=="wrong_grant":r["matrix"][0]["outcome"]="CONNECTED" if r["matrix"][0]["outcome"]!="CONNECTED" else "CONNECT_TIMEOUT"
            elif change=="delta":r["matrix"][0]["counter_delta"]=True
            elif change=="counter":r["packet_counters"][n.DENY]=17
            elif change=="extra":r["packet_counters"]["extra"]=100
            elif change=="root":r["root_authority_revoked_before_policy"]=False
            elif change=="app":r["application_case_statuses"]["post_policy_stale_cas_denied"]=200
            elif change=="systemd":r["systemd_application_units_deployed"]=True
            elif change=="host":r["host_firewall_applied"]=True
            else:r["rules_sha256"]="0"*64
            with self.subTest(change=change),self.assertRaises(ValueError):n.verify_report(r)

class IntegratedTests(unittest.TestCase):
    def test_runtime_exact_legacy_and_application_inventory(self):
        c2.verify_runtime(runtime(),COMMIT)
        for change in ("count","uid","case","audit","scope","probe","provider","commit"):
            r=runtime()
            if change=="count":r["case_count"]=60
            elif change=="uid":r["principals"]["gateway"]["uid"]=0
            elif change=="case":r["cases"][-1]["http_status"]=403
            elif change=="audit":r["backend_audit_event_count"]=1
            elif change=="scope":r["production_host_isolation"]="ESTABLISHED"
            elif change=="probe":r["probe_counts"]["directory_denials"]=0
            elif change=="provider":r["provider_connected"]=True
            else:r["candidate_commit"]="b"*40
            with self.subTest(change=change),self.assertRaises(ValueError):c2.verify_runtime(r,COMMIT)

    def test_pinned_report_cannot_expand_scope(self):
        # Synthesized report shape, not execution evidence. C1 verifier is mocked.
        receipt=c2.source_receipt(COMMIT);sp=b.sha(b.encoded(receipt));old_pin="d"*64
        old={"sha256":"e"*64}
        preflight={"classification":"PHASE21C1_VM_PREFLIGHT_ONLY",
                   "host":{"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","effective_uid":0,
                           "systemd_pid1":True,"tools":{k:"/usr/bin/"+k for k in ("systemd-run","systemctl","nft","setpriv","git")},
                           "numeric_id_collisions":[],"ready":True,"host_firewall_applied":False,"configuration_applied":False,**b.AUTHORITY},
                   "vm_detected":"kvm","container_detected":"none","system_python":[3,12,0],"ready":True,
                   "disposability_independently_verified":False,"configuration_applied":False,**b.AUTHORITY}
        base={"classification":"PHASE21C2_ACTUAL_INTEGRATED_FIXTURE_EVIDENCE_ONLY","candidate_commit":COMMIT,
              "source_receipt":receipt,"c1_predecessor_commit":c2.BASELINE,"c1_report_pin":old_pin,
              "c1_verification_sha256":old["sha256"],"preflight":preflight,"operator_attestation":c2.ATTEST,
              "release_archive_sha256":c2.RELEASE_PIN,"extracted_binary_sha256":c2.BINARY_PIN,
              "supervisor_namespace_unchanged":True,"runtime":runtime(),"production_application_deployed":False,
              "independent_execution_attestation":False,"operational_acceptance":"BLOCKED",**b.AUTHORITY}
        with mock.patch.object(c2,"verify_c1",return_value=old):
            report=b.seal(base)
            r=c2.verify(report,COMMIT,sp,b.sha(b.encoded(report)),Path("/mocked"),old_pin)
            self.assertFalse(r["production_admission"])
            self.assertEqual(r["operational_acceptance"],"BLOCKED")
            for field,v in (("production_application_deployed",True),("actual_api_spend",1),("independent_D7","PASS"),
                            ("supervisor_namespace_unchanged",False),("c1_report_pin","0"*64),
                            ("release_archive_sha256","0"*64),("extracted_binary_sha256","0"*64)):
                altered=b.seal(dict(base,**{field:v}))
                with self.subTest(field=field),self.assertRaises(ValueError):
                    c2.verify(altered,COMMIT,sp,b.sha(b.encoded(altered)),Path("/mocked"),old_pin)
            with self.assertRaises(ValueError):c2.verify(report,COMMIT,"0"*64,b.sha(b.encoded(report)),Path("/mocked"),old_pin)
            with self.assertRaises(ValueError):c2.verify(report,COMMIT,sp,"0"*64,Path("/mocked"),old_pin)

    def test_wrong_attestation_never_checks_environment(self):
        with mock.patch.object(c1,"readiness") as ready,mock.patch.object(c2,"run_child") as run:
            with self.assertRaises(ValueError):c2.collect(COMMIT,"0"*64,Path("/c1"),"0"*64,Path("/archive"),"shared",Path("/out"))
            ready.assert_not_called();run.assert_not_called()

    def test_unready_container_never_launches_or_extracts(self):
        with mock.patch.object(c1,"readiness",return_value={"ready":False}),mock.patch.object(c2,"run_child") as run,mock.patch.object(c2,"extract_binary") as extract:
            with self.assertRaises(ValueError):c2.collect(COMMIT,"0"*64,Path("/c1"),"0"*64,Path("/archive"),c2.ATTEST,Path("/out"))
            run.assert_not_called();extract.assert_not_called()

    def test_c1_pin_wrong_malformed_never_accepts(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"c1.json";p.write_bytes(b'{}\n')
            for pin in ("0"*64,b.sha(p.read_bytes())):
                with self.assertRaises(ValueError):c2.verify_c1(p,pin)

    def test_binary_archive_must_match_pin_before_tar_parse(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);archive=root/"wrong.tar.gz";archive.write_bytes(b"not a release")
            with mock.patch.object(c2.tarfile,"open") as tar:
                with self.assertRaises(ValueError):c2.extract_binary(archive,root)
                tar.assert_not_called()
                self.assertFalse((root/"bao").exists())

    def test_pinned_toy_archive_extracts_only_binary_and_rejects_traversal(self):
        # Synthetic tar fixture with substituted pins solely for testing parser.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);raw=b"not an executable"
            for i,name in enumerate(("bao","../bao")):
                archive=root/("input"+str(i)+".tar.gz")
                with tarfile.open(archive,"w:gz") as tf:
                    ti=tarfile.TarInfo(name);ti.size=len(raw);tf.addfile(ti,io.BytesIO(raw))
                out=root/("out"+str(i));out.mkdir()
                with mock.patch.object(c2,"RELEASE_PIN",b.sha(archive.read_bytes())),mock.patch.object(c2,"BINARY_PIN",b.sha(raw)):
                    if i==0:self.assertEqual(c2.extract_binary(archive,out).read_bytes(),raw)
                    else:
                        with self.assertRaises(ValueError):c2.extract_binary(archive,out)
                        self.assertFalse((out/"bao").exists())

    def test_binary_copy_rejects_symlinks_and_size(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/"input";p.write_bytes(b"x"*8);link=root/"link";link.symlink_to(p)
            for src,limit in ((p,4),(link,16)):
                with self.assertRaises(ValueError):c2.copied_file(src,root/"dest",limit,"0"*64)

    def test_inner_namespace_guard_before_any_network_action(self):
        with mock.patch.object(c2.os,"geteuid",return_value=0),mock.patch.object(c2.os,"getpid",return_value=10),mock.patch.object(c2.os,"getppid",return_value=1),mock.patch.object(c2.os,"readlink",return_value="pid:[9]"),mock.patch.object(b,"new_loopback_namespace") as fresh:
            with self.assertRaises(ValueError):c2.inner(COMMIT,Path("/bao"),"pid:[9]","0"*64,Path("/c1"),"0"*64,c2.ATTEST)
            fresh.assert_not_called()

    def test_admit_denied(self):
        r=subprocess.run([sys.executable,"-m",c2.MODULE,"admit"],capture_output=True)
        self.assertEqual(r.returncode,3)

if __name__=="__main__":unittest.main()
