"""Operational identity policy compiler and preflight; NO secret resolution or network.

Outputs are proposed OpenBao KV-v2 ACL documents, never applied. The policy
model tests declared ACL intent only; authentication and enforcement on a real
secret manager require a separate independently reviewed deployment.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY
from .provider_credentials import policy as credential_policy,qualification as credential_qualification
from .provider_monetary import policy as monetary_policy
from .phase20_register import candidate,require

BASELINE="c58b52aa9dae371264157c9877429533a1f558dd"
CLASS="PHASE21_IDENTITY_PREFLIGHT_ONLY"
DATA="qe-provider/data/openai"
META="qe-provider/metadata/openai"
POLICIES={
    "gateway":{"path":{DATA:{"capabilities":["read"]}}},
    "custodian":{"path":{DATA:{"capabilities":["create","update"]}}},
    "auditor":{"path":{META:{"capabilities":["read"]}}},
}
SERVICES={
    "orchestrator":(11001,[]),"gateway":(11002,["gateway"]),
    "custodian":(11003,["custodian"]),"auditor":(11004,["auditor"]),
    "ledger":(11005,[]),"dashboard":(11006,[]),"recovery":(11007,[]),
}
OPERATIONS=("read","create","update","delete","list","patch","sudo")
PATHS=(DATA,META,"qe-provider/data/other","qe-provider/data/openai/extra",
       "qe-provider/delete/openai","qe-provider/destroy/openai","qe-provider/undelete/openai",
       "auth/token/create","sys/policies/acl/admin","sys/mounts")
MAX=256*1024

def seal(body):return dict(body,sha256=digest(body))
def encoded(value):return (canonical(value)+"\n").encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def plan(commit):
    candidate(commit)
    return seal({"schema":1,"classification":CLASS,"candidate_commit":commit,
        "review_baseline_commit":BASELINE,"configuration_status":"PROPOSED_NOT_APPLIED",
        "credential_policy_sha256":credential_policy()["sha256"],
        "monetary_policy_sha256":monetary_policy()["sha256"],
        "secret_manager":{"candidate":"OpenBao","engine":"kv-v2","mount":"qe-provider",
                          "endpoint":None,"credential_reference":None,"configured":False,
                          "token_default_policy":False,"proposed_token_ttl_seconds":300,
                          "proposed_token_max_ttl_seconds":900,"live_access_enabled":False},
        "services":{n:{"proposed_uid":uid,"proposed_policies":policies[:],
                       "credential_available":False,"external_egress":[]}
                    for n,(uid,policies) in SERVICES.items()},
        "acl_documents":json.loads(canonical(POLICIES)),
        "proposed_internal_flows":[["orchestrator","gateway"],["gateway","ledger"],
                                   ["gateway","secret-manager"],["custodian","secret-manager"],
                                   ["auditor","secret-manager"],["dashboard","ledger"]],
        "proposed_future_egress":{"gateway":{"host":"api.openai.com","port":443,"scheme":"https",
                                               "enabled":False},"all_other_services":"DENY"},
        "requirements":["independent_service_identity_and_mtls","separate_credential_custodian",
                        "verified_effective_token_policies_without_default_or_inherited_grants",
                        "kv_version_cas_and_rotation","provider_side_revocation",
                        "verified_firewall_dns_and_tls_egress","administrative_mfa",
                        "audit_redaction_and_failure_denial","independent_D7_D8_D9_review"],
        "secret_loaded":False,"provider_connected":False,"holdout_release_authorized":False,**AUTHORITY})
def validate(value,commit):
    require(type(value) is dict and canonical(value)==canonical(plan(commit)),"unreviewed identity plan")
    return value
def intended_access(p,commit,service,path,op):
    validate(p,commit)
    if type(service) is not str or type(path) is not str or type(op) is not str:
        return False
    if service not in SERVICES or op not in OPERATIONS:return False
    return any(op in p["acl_documents"][name]["path"].get(path,{}).get("capabilities",[])
               for name in p["services"][service]["proposed_policies"])
def actual_access(*args,**kwargs):
    # No auth, credential retrieval, token creation, network or side effect.
    return {"status":"DENY_UNADMITTED","secret_loaded":False,"external_calls":0,"actual_api_spend":0}
def preflight(p,commit):
    validate(p,commit)
    matrix=[]
    for service in SERVICES:
        for path in PATHS:
            for op in OPERATIONS:
                allowed=intended_access(p,commit,service,path,op)
                expected=(service,path,op) in {
                    ("gateway",DATA,"read"),("custodian",DATA,"create"),
                    ("custodian",DATA,"update"),("auditor",META,"read")}
                require(allowed==expected,"proposed ACL mismatch")
                result=actual_access(service,path,op)
                require(result["status"]=="DENY_UNADMITTED" and result["secret_loaded"] is False,
                        "unexpected actual authority")
                matrix.append({"service":service,"path":path,"operation":op,
                               "proposed_acl": "ALLOW" if allowed else "DENY","actual":"DENY"})
    lifecycle=credential_qualification()
    require(lifecycle["status"]=="PASS_METADATA_FIXTURES_ONLY" and lifecycle["credential_loaded"] is False,
            "credential lifecycle evidence failed")
    return seal({"classification":CLASS,"candidate_commit":commit,"plan_sha256":p["sha256"],
                 "status":"PASS_DRY_RUN_ONLY","matrix":matrix,
                 "proposed_allowed":sum(x["proposed_acl"]=="ALLOW" for x in matrix),
                 "proposed_denied":sum(x["proposed_acl"]=="DENY" for x in matrix),
                 "actual_denied":len(matrix),"credential_lifecycle":lifecycle,
                 "effective_secret_manager_policy":"NOT_TESTED","authenticated_identity":"NOT_ESTABLISHED",
                 "actual_egress_enforcement":"NOT_ESTABLISHED","independent_D7":"BLOCKED",
                 "secret_loaded":False,"provider_connected":False,"holdout_release_authorized":False,**AUTHORITY})
def documents(commit):
    p=plan(commit)
    return {"plan.json":encoded(p),"preflight.json":encoded(preflight(p,commit)),
            **{"proposed-"+name+".json":encoded(doc) for name,doc in p["acl_documents"].items()}}
def create(root,commit):
    root=Path(root)
    root.mkdir(mode=0o700)
    files=documents(commit)
    for name,raw in files.items():
        with (root/name).open("xb") as f:f.write(raw)
    manifest="".join(f"{sha(raw)}  {name}\n" for name,raw in sorted(files.items())).encode()
    with (root/"SHA256SUMS").open("xb") as f:f.write(manifest)
    return verify(root,commit,sha(manifest))
def verify(root,commit,manifest_pin):
    root=Path(root)
    require(root.is_dir() and not root.is_symlink(),"regular preflight directory required")
    expected=documents(commit)
    require({p.name for p in root.iterdir()}==set(expected)|{"SHA256SUMS"},"preflight inventory mismatch")
    def read(name):
        p=root/name
        require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=MAX,"bounded regular artifact required")
        with p.open("rb") as f:raw=f.read(MAX+1)
        require(len(raw)<=MAX,"artifact size limit");return raw
    manifest=read("SHA256SUMS")
    require(type(manifest_pin) is str and re.fullmatch("[0-9a-f]{64}",manifest_pin) and sha(manifest)==manifest_pin,
            "manifest pin mismatch")
    require(manifest=="".join(f"{sha(raw)}  {name}\n" for name,raw in sorted(expected.items())).encode(),
            "manifest differs from reviewed proposal")
    for name,raw in expected.items():require(read(name)==raw,"preflight artifact differs: "+name)
    return {"classification":CLASS,"candidate_commit":commit,"status":"PASS_DRY_RUN_ONLY",
            "manifest_sha256":manifest_pin,"verified_files":len(expected),"independent_D7":"BLOCKED",**AUTHORITY}
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for name in ("create","verify"):
        a=sub.add_parser(name);a.add_argument("root",type=Path);a.add_argument("--commit",required=True)
        if name=="verify":a.add_argument("--manifest-pin",required=True)
    a=p.parse_args()
    r=create(a.root,a.commit) if a.action=="create" else verify(a.root,a.commit,a.manifest_pin)
    print(canonical(r))
if __name__=="__main__":main()
