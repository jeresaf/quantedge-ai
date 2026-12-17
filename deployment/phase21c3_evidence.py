"""Pinned C3 local and hosted fixture report reconciliation; never admission."""
import argparse
import json
from pathlib import Path
from deployment import phase21b_boundary as b
from deployment import phase21c3_gate as g
from deployment import phase21c3_live as live

SOURCE_PATHS=("deployment/phase21b_boundary.py","deployment/phase21b_renewal.py",
              "deployment/phase21c3_gate.py","deployment/phase21c3_live.py",
              "deployment/phase21c3_openbao.py","deployment/phase21c3_evidence.py",
              "deployment/phase21_certificate_lifecycle.py","deployment/phase21_transport_identity.py",
              "deployment/phase21_openbao_fixture.py","deployment/phase21_workload_identity.py")
# Exact expected order with precise status alternatives for native OpenBao APIs.
HOSTED_CASES=(
 ("old_gateway_native_token_lookup",(200,)),("initial_live_gateway_read",(200,)),
 ("not_due_no_rotation","pass"),("scheduled_lock_child_abrupt_exit","pass"),
 ("locked_old_gateway_denied",(503,)),("locked_auditor_denied",(503,)),
 ("replacement_backend_unenrolled_denied",(400,403)),("replacement_backend_role_enroll",(200,204)),
 ("replacement_native_token_login",(200,)),("issued_replacement_still_denied",(503,)),
 ("signed_front_and_backend_crls_verified","pass"),("backend_signed_crl_reload",(200,204)),
 ("backend_crl_readback",(200,)),("old_backend_leaf_login_denied",(400,403)),
 ("native_old_bearer_survives_crl_until_revoke",(200,)),("retired_backend_role_delete",(200,204)),
 ("actual_old_openbao_token_revoke",(200,204)),("retired_token_replay_new_cert_denied",(403,)),
 ("retired_token_replay_other_cert_denied",(403,)),("replacement_token_wrong_path_denied",(403,)),
 ("replacement_token_reads_same_version",(200,)),("revoked_marker_child_abrupt_exit","pass"),
 ("revoked_stage_broker_denied",(503,)),("validated_stage_broker_denied",(503,)),
 ("activation_failure_broker_denied",(503,)),("forward_only_generation_advanced","pass"),
 ("replacement_gateway_live_read",(200,)),("retired_front_tls_denied_after_reload","transport_denied"),
 ("unrelated_auditor_survives",(200,)),("replacement_other_role_denied",(403,)),
)

def require(ok,msg):b.require(ok,msg)

def read(path,limit=2*1024*1024):
    path=Path(path);require(path.is_file() and not path.is_symlink() and path.stat().st_size<=limit,"bounded regular file required")
    raw=path.read_bytes();require(len(raw)<=limit,"report size limit")
    return raw

def source_receipt(commit):
    b.candidate(commit);root=Path(__file__).resolve().parent.parent
    return {"candidate_commit":commit,"files":{p:b.sha(read(root/p)) for p in SOURCE_PATHS}}

def source(commit,pin):
    r=source_receipt(commit);require(g.pin(pin) and b.sha(b.encoded(r))==pin,"source receipt pin mismatch")
    return r

def exact(actual,expected):
    require(type(actual) is dict and b.canonical(actual)==b.canonical(expected),"report scope or seal mismatch")

def local_report(report,commit,files):
    exact(report,b.seal({"classification":"PHASE21C3_LIVE_LOOPBACK_TLS_ROTATION_FIXTURE_ONLY","candidate_commit":commit,
                         "case_count":len(live.CASES),"cases":list(live.CASES),"actual_tls13_mtls":True,
                         "actual_signed_crl":True,"actual_abrupt_child_exits":2,"actual_listener_restarts":2,
                         "same_uid":True,"actual_openbao_token_revocation":False,"synthetic_backend_token_only":True,
                         "production_scheduler_deployed":False,"independent_execution_attestation":False,
                         "source_sha256":files["deployment/phase21c3_live.py"],"gate_sha256":files["deployment/phase21c3_gate.py"],**b.AUTHORITY}))

def hosted_nested(report):
    require(type(report) is dict,"hosted report object")
    rows=report.get("cases");require(type(rows) is list and len(rows)==len(HOSTED_CASES),"hosted case inventory")
    for row,(name,result) in zip(rows,HOSTED_CASES):
        require(type(row) is dict and row.get("case")==name,"hosted case order")
        if isinstance(result,tuple):
            require(type(row.get("http_status")) is int and row["http_status"] in result,"hosted HTTP mismatch: "+name)
            exact(row,{"case":name,"http_status":row["http_status"]})
        else:exact(row,{"case":name,result:True})
    root=Path(__file__).resolve().parent
    exact(report,b.seal({"classification":"PHASE21C3_REAL_OPENBAO_LIVE_ROTATION_FIXTURE_ONLY",
                         "case_count":len(HOSTED_CASES),"cases":rows,"actual_openbao_token_revocation":True,
                         "actual_signed_crl_reload":True,"actual_broker_forward_only_recovery":True,
                         "actual_abrupt_journal_child_exits":2,"native_bearer_survived_crl_observed":True,
                         "same_uid":True,"distinct_uid_reload":"NOT_TESTED","production_scheduler_deployed":False,
                         "independent_execution_attestation":False,"source_sha256":b.sha(read(root/"phase21c3_openbao.py")),
                         "gate_sha256":b.sha(read(root/"phase21c3_gate.py")),**b.AUTHORITY}))

def legacy_seal(r):
    # Legacy registry digest uses ASCII JSON escaping.
    require(type(r) is dict and g.pin(r.get("sha256")),"missing legacy seal")
    raw=json.dumps({k:v for k,v in r.items() if k!="sha256"},sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    require(b.sha(raw)==r["sha256"],"legacy report seal mismatch")

def hosted_parent(report,commit):
    legacy_seal(report)
    require(report.get("candidate_commit")==commit and report.get("classification")=="PHASE21_OPENBAO_ISOLATED_FIXTURE_ONLY",
            "wrong hosted candidate/scope")
    require(report.get("binary_sha256")=="3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8","unexpected Bao binary")
    for field in ("production_admission","research_admission","release_authorized","actual_provider_credential_loaded","provider_connected","holdout_accessed"):
        require(report.get(field) is False,"unsafe hosted authority")
    require(type(report.get("actual_api_spend")) is int and report["actual_api_spend"]==0 and report.get("independent_D7")=="BLOCKED","unsafe hosted authority")
    t=report["transport_qualification"];legacy_seal(t)
    require(t.get("candidate_commit")==commit and t.get("same_uid_loopback_fixture") is True and t.get("promotion")=="BLOCKED","wrong transport scope")
    nested=t["certificate_lifecycle_qualification"]["live_rotation_qualification"];hosted_nested(nested)
    return nested

def verify(commit,source_pin,local_path,local_pin,hosted_path=None,hosted_pin=None):
    r=source(commit,source_pin);raw=read(local_path)
    require(g.pin(local_pin) and b.sha(raw)==local_pin,"local report pin mismatch")
    local_report(g.strict(raw),commit,r["files"])
    hosted="NOT_SUPPLIED"
    if hosted_path is not None:
        raw=read(hosted_path);require(g.pin(hosted_pin) and b.sha(raw)==hosted_pin,"hosted report pin mismatch")
        hosted_parent(g.strict(raw),commit);hosted="PINNED_REPORT_RECONCILED_ONLY"
    else:require(hosted_pin is None,"hosted pin without report")
    return b.seal({"classification":"PHASE21C3_PINNED_FIXTURE_EVIDENCE_ONLY","candidate_commit":commit,
                   "source_pin":source_pin,"local_report_pin":local_pin,"local_live_tls_fixture":"PASS",
                   "hosted_openbao_report":hosted,"hosted_report_pin":hosted_pin,
                   "actual_vm_C1_C2_admission":"BLOCKED","operational_acceptance":"BLOCKED",
                   "independent_execution_attestation":False,**b.AUTHORITY})

def main():
    ap=argparse.ArgumentParser(description=__doc__);s=ap.add_subparsers(dest="action",required=True)
    s.add_parser("admit")
    r=s.add_parser("source-receipt");r.add_argument("--commit",required=True)
    v=s.add_parser("verify");v.add_argument("--commit",required=True);v.add_argument("--source-pin",required=True)
    v.add_argument("--local",type=Path,required=True);v.add_argument("--local-pin",required=True)
    v.add_argument("--hosted",type=Path);v.add_argument("--hosted-pin");v.add_argument("--output",type=Path,required=True)
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: no operational authority\n")
    if a.action=="source-receipt":result=source_receipt(a.commit)
    else:
        require(not a.output.exists() and not a.output.is_symlink(),"fresh output required")
        result=verify(a.commit,a.source_pin,a.local,a.local_pin,a.hosted,a.hosted_pin)
        b.write_new(a.output,b.encoded(result))
    print(b.canonical(result).decode())

if __name__=="__main__":main()
