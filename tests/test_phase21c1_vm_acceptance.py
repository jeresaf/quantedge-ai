"""Schema/guard tests only. No root-dependent test is skipped or faked as VM evidence."""
import copy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from deployment import phase21b_boundary as b
from deployment import phase21b_host_fixture as h
from deployment import phase21c1_vm_acceptance as c

COMMIT="f"*40

def fixture_preflight():
    return {"classification":"PHASE21C1_VM_PREFLIGHT_ONLY",
            "host":{"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","effective_uid":0,"systemd_pid1":True,
                    "tools":{n:"/usr/bin/"+n for n in ("systemd-run","systemctl","nft","setpriv","git")},
                    "numeric_id_collisions":[],"ready":True,"host_firewall_applied":False,"configuration_applied":False,**b.AUTHORITY},
            "vm_detected":"kvm","container_detected":"none","system_python":[3,12,0],"ready":True,
            "disposability_independently_verified":False,"configuration_applied":False,**b.AUTHORITY}

def fixture_runtime(receipt):
    fw={"namespace":{"new_network_namespace":True,"interfaces":["lo"],"host_network_touched":False,
                     "namespace_uid":0,"ipv4_default_route":False},
        "distinct_uid_count":9,"allowed":7,"denied":65,"matrix":[{"source":a,"target":d,
            "outcome":"EXCHANGED" if (a,d) in b.EDGES else "CONNECT_TIMEOUT"} for a in b.ROLES for d in b.ROLES if a!=d],
        "listeners_preverified":9,"packet_counters":{**{"grant-"+a+"-"+d:1 for a,d in b.EDGES},"denied-new-or-other":65},
        "nftables_applied_in_disposable_namespace":True,"host_firewall_applied":False,"rules_sha256":b.sha(h.nft_rules().encode())}
    systemd={"transient_units":9,"distinct_uid_count":9,"denial_probes":72,
             "reports":{r:{"role":r,"effective_uid":uid,"denials":dict.fromkeys(c.PROBES,"EPERM"),
                           "exchanged_with":[],"seccomp_default":"EPERM","capabilities":dict(c.CAPS)} for r,uid in b.ROLES.items()},
             "persistent_units_created":False,"persistent_users_created":False}
    return b.seal({"classification":"PHASE21B_DISPOSABLE_VM_RUNTIME_FIXTURE_ONLY","candidate_commit":COMMIT,
                   "firewall":fw,"systemd":systemd,"source_sha256":receipt["files"]["deployment/phase21b_host_fixture.py"],
                   "probe_source_sha256":receipt["files"]["deployment/phase21b_boundary.py"],"mtls_tested":False,
                   "application_deployed":False,"production_host_isolation":"NOT_ESTABLISHED",**b.AUTHORITY})

def sample():
    receipt=c.source_receipt(COMMIT)
    return b.seal({"classification":"PHASE21C1_DISPOSABLE_VM_REPEAT_EVIDENCE_ONLY","candidate_commit":COMMIT,
                   "source_receipt":receipt,"preflight":fixture_preflight(),"operator_attestation":c.ATTEST,
                   "trials":[{"trial":i,"run_id":str(i)*32,"runtime":fixture_runtime(receipt),
                              "supervisor_namespace_unchanged":True,"residual_units_before":[],"residual_units_after":[]} for i in (1,2)],
                   "physical_independence":"NOT_ESTABLISHED","cleanup_verified":"SUPERVISOR_NAMESPACE_AND_TRANSIENT_UNIT_INVENTORY_ONLY",
                   "prior_ci":{"commit":c.BASELINE,"successful_run_ids":list(c.PRIOR_CI_RUNS),"candidate_ci_verified":False,
                               "independently_signed":False},**b.AUTHORITY})

def reseal(x):
    x.pop("sha256",None);x.update(b.seal(x))

def verify(report):
    return c.verify(report,COMMIT,b.sha(b.encoded(report["source_receipt"])),b.sha(b.encoded(report)))

class VMReportChecks(unittest.TestCase):
    def test_schema_positive_only_not_actual_vm_execution(self):
        r=verify(sample())
        self.assertEqual(r["directed_flow_checks"],144)
        self.assertEqual(r["denied_connections"],130)
        self.assertEqual(r["systemd_denial_probes"],144)
        self.assertFalse(r["production_admission"])
        self.assertFalse(r["independent_execution_attestation"])

    def test_external_pin_wrong_source_or_report_or_commit(self):
        r=sample();sp=b.sha(b.encoded(r["source_receipt"]));rp=b.sha(b.encoded(r))
        for commit,source,report in ((COMMIT,"0"*64,rp),(COMMIT,sp,"0"*64),("a"*40,sp,rp)):
            with self.subTest(commit=commit,source=source,report=report),self.assertRaises(ValueError):
                c.verify(r,commit,source,report)

    def test_repin_reseal_forged_source_denied(self):
        r=sample();r["source_receipt"]["files"][c.SOURCE_PATHS[0]]="0"*64;reseal(r)
        with self.assertRaises(ValueError):verify(r)

    def test_repin_wrong_classification_or_authority_denied(self):
        for key,value in (("classification","PRODUCTION_PASS"),("production_admission",True),
                          ("actual_api_spend",False),("independent_D7","PASS"),("physical_independence","ESTABLISHED")):
            r=sample();r[key]=value;reseal(r)
            with self.subTest(key=key),self.assertRaises(ValueError):verify(r)

    def test_preflight_repin_denies_container_unready_unknown_root(self):
        for path,value in [(("container_detected",),"docker"),(("vm_detected",),"UNAVAILABLE"),
                           (("vm_detected",),"none"),(("system_python",),[3,11,9]),(("ready",),False),
                           (("host","effective_uid"),1000),(("host","systemd_pid1"),False),
                           (("host","numeric_id_collisions"),[{}])]:
            r=sample();obj=r["preflight"]
            for k in path[:-1]:obj=obj[k]
            obj[path[-1]]=value;reseal(r)
            with self.subTest(path=path),self.assertRaises(ValueError):verify(r)

    def test_repin_incomplete_duplicated_trial_or_cleanup(self):
        for change in ("omit","duplicate","cleanup","namespace"):
            r=sample()
            if change=="omit":r["trials"].pop()
            elif change=="duplicate":r["trials"][1]["run_id"]=r["trials"][0]["run_id"]
            elif change=="cleanup":r["trials"][1]["residual_units_after"]=["fixture.service"]
            else:r["trials"][1]["supervisor_namespace_unchanged"]=False
            reseal(r)
            with self.subTest(change=change),self.assertRaises(ValueError):verify(r)

    def test_repin_matrix_bad_outcome_duplicate_missing_probe(self):
        for change in ("outcome","duplicate","missing","denied_count","counter","grant","rules","namespace"):
            r=sample();t=r["trials"][0]["runtime"];fw=t["firewall"]
            if change=="outcome":fw["matrix"][0]["outcome"]="CONNECT_TIMEOUT" if fw["matrix"][0]["outcome"]=="EXCHANGED" else "EXCHANGED"
            elif change=="duplicate":fw["matrix"][1]=dict(fw["matrix"][0])
            elif change=="missing":fw["matrix"].pop()
            elif change=="denied_count":fw["denied"]=64
            elif change=="counter":fw["packet_counters"]["denied-new-or-other"]=64
            elif change=="grant":fw["packet_counters"]["grant-orchestrator-gateway"]=True
            elif change=="rules":fw["rules_sha256"]="0"*64
            else:fw["namespace"]["interfaces"]=["lo","eth0"]
            reseal(t);reseal(r)
            with self.subTest(change=change),self.assertRaises(ValueError):verify(r)

    def test_repin_uid_probe_capability_persistent_units_denied(self):
        for change in ("uid","cap","probe","persist","mtls","host_firewall"):
            r=sample();t=r["trials"][1]["runtime"];s=t["systemd"];worker=s["reports"]["gateway"]
            if change=="uid":worker["effective_uid"]=b.ROLES["ledger"]
            elif change=="cap":worker["capabilities"]["effective"]=1
            elif change=="probe":worker["denials"]["new_unix"]="EACCES"
            elif change=="persist":s["persistent_units_created"]=True
            elif change=="mtls":t["mtls_tested"]=True
            else:t["firewall"]["host_firewall_applied"]=True
            reseal(t);reseal(r)
            with self.subTest(change=change),self.assertRaises(ValueError):verify(r)

    def test_noncanonical_duplicate_json_and_symlink(self):
        for raw in (b'{"x":1,"x":1}\n',b'{"x": 1}\n'):
            with self.assertRaises(ValueError):c.strict(raw)
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"target";p.write_bytes(b'{}\n')
            link=p.with_name("link");link.symlink_to(p)
            with self.assertRaises(ValueError):c.read_regular(link)
            with self.assertRaises(ValueError):c.read_regular(p,limit=1)

class VMGuardChecks(unittest.TestCase):
    def test_wrong_attestation_no_preflight_or_root_command(self):
        with mock.patch.object(c,"readiness") as p,mock.patch.object(h,"qualify") as q:
            with self.assertRaises(ValueError):c.collect(COMMIT,"PRODUCTION","0"*64,Path("/invalid"))
            p.assert_not_called();q.assert_not_called()

    def test_unready_preflight_no_checkout_or_privileged_execution(self):
        with mock.patch.object(c,"readiness",return_value={"ready":False}),mock.patch.object(c,"secure_checkout") as p,mock.patch.object(h,"qualify") as q:
            with self.assertRaises(ValueError):c.collect(COMMIT,c.ATTEST,"0"*64,Path("/invalid"))
            p.assert_not_called();q.assert_not_called()

    def test_ready_host_but_container_refused(self):
        with mock.patch.object(h,"preflight",return_value=fixture_preflight()["host"]),mock.patch.object(c,"detect",side_effect=["kvm","docker"]),mock.patch.object(c,"python_probe",return_value=[3,12,0]):
            self.assertFalse(c.readiness()["ready"])

    def test_source_pin_failure_no_privileged_fixture(self):
        with mock.patch.object(c,"readiness",return_value=fixture_preflight()),mock.patch.object(c,"secure_checkout",return_value=Path("/root/fake")),mock.patch.object(h,"qualify") as q:
            with self.assertRaises(ValueError):c.collect(COMMIT,c.ATTEST,"0"*64,Path("/root/output.json"))
            q.assert_not_called()

    def test_existing_units_refuse_trial(self):
        with mock.patch.object(c,"readiness",return_value=fixture_preflight()),mock.patch.object(c,"secure_checkout",return_value=Path("/root/fake")),mock.patch.object(c,"root_owned"),mock.patch.object(c,"residual_units",return_value=["qe21b-fixture-old.service"]),mock.patch.object(h,"qualify") as q:
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(ValueError):c.collect(COMMIT,c.ATTEST,b.sha(b.encoded(c.source_receipt(COMMIT))),Path(td)/"report.json")
            q.assert_not_called()

    def test_mocked_collection_control_flow_and_no_partial_report(self):
        # Synthetic verification only; privileged fixture itself is never called.
        receipt=c.source_receipt(COMMIT);pin=b.sha(b.encoded(receipt))
        for failure in ("none","second_trial","unit_residue","namespace"):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as td:
                path=Path(td)/"report.json"
                outcomes=[fixture_runtime(receipt),fixture_runtime(receipt)]
                if failure=="second_trial":outcomes[1]=ValueError("second trial failed")
                unit_inventory=[[],[],[],[]] if failure!="unit_residue" else [[],["unexpected.service"]]
                namespaces=["net:[1]"]*4 if failure!="namespace" else ["net:[1]","net:[2]"]
                with mock.patch.object(c,"readiness",return_value=fixture_preflight()),mock.patch.object(c,"secure_checkout",return_value=Path("/root/fake")),mock.patch.object(c,"root_owned"),mock.patch.object(c,"residual_units",side_effect=unit_inventory),mock.patch.object(c,"runtime_namespace",side_effect=namespaces),mock.patch.object(h,"qualify",side_effect=outcomes) as q:
                    if failure=="none":
                        result=c.collect(COMMIT,c.ATTEST,pin,path)
                        self.assertEqual(q.call_count,2)
                        self.assertEqual(c.verify(c.strict(path.read_bytes()),COMMIT,pin,result["report_sha256"])["fixture_evidence"],"PASS")
                    else:
                        with self.assertRaises(ValueError):c.collect(COMMIT,c.ATTEST,pin,path)
                        self.assertFalse(path.exists())

    def test_insecure_checkout_path_denied(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"writable";p.mkdir();p.chmod(0o777)
            with self.assertRaises(ValueError):c.root_owned(p)
            link=p.with_name("link");link.symlink_to(p)
            with self.assertRaises(ValueError):c.root_owned(link)

    def test_admit_always_denied(self):
        r=subprocess.run([sys.executable,"-m","deployment.phase21c1_vm_acceptance","admit"],capture_output=True)
        self.assertEqual(r.returncode,3)
        self.assertIn(b"DENIED",r.stderr)

if __name__=="__main__":unittest.main()
