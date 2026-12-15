"""Fabricated credential lifecycle metadata only; no secret resolution interface."""
import argparse
from .experiment_registry import canonical,digest
from .intelligence_capabilities import exact
from .provider_adapter import configuration

OWNER="fixture-credential-custodian"
WORKER="fixture-provider-worker"
AUDITOR="fixture-auditor"
REFERENCE="fabricated-reference-only"
ACTIONS=("register","rotate","revoke")
STATUSES=("UNREGISTERED","ACTIVE_METADATA","ACTIVE_METADATA","REVOKED_METADATA")

def policy():
    body={"classification":"UNAPPROVED_CREDENTIAL_ISOLATION_DESIGN",
          "adapter_configuration_sha256":configuration()["sha256"],
          "fixture_reference":REFERENCE,"metadata_owner":OWNER,
          "metadata_auditor":AUDITOR,"fixture_worker":WORKER,
          "secret_manager":None,"real_credential_reference":None,
          "secret_resolution_enabled":False,"external_network_enabled":False,
          "future_requirements":["dedicated_secret_custodian","isolated_transport_identity",
              "least_privilege_provider_scope","short_lived_credentials_where_supported",
              "rotation_and_revocation_verified_by_provider","restricted_egress",
              "no_secret_in_agent_context_or_audit","independent_security_review"],
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def metadata(stage):
    if type(stage) is not int or not 0<=stage<=3:
        raise ValueError("invalid fixed lifecycle stage")
    body={"classification":"FABRICATED_CREDENTIAL_METADATA_ONLY",
          "policy_sha256":policy()["sha256"],"reference":REFERENCE,
          "stage":stage,"generation":min(stage,2),"status":STATUSES[stage],
          "credential_loaded":False,"secret_resolved":False}
    return dict(body,sha256=digest(body))

def verified(current):
    if type(current) is not dict or type(current.get("stage")) is not int:
        raise ValueError("invalid metadata")
    expected=metadata(current["stage"])
    if not exact(current,expected):
        raise PermissionError("unreviewed metadata")
    return expected

def audit(event,reason,before,after):
    # Only internally constructed enum-like fields, never arbitrary input values.
    body={"classification":"FIXTURE_METADATA_AUDIT_ONLY","event":event,
          "reason":reason,"prior_sha256":before["sha256"],"next_sha256":after["sha256"],
          "generation":after["generation"],"metadata_status":after["status"],
          "secret_resolved":False,"credential_loaded":False}
    return dict(body,sha256=digest(body))

def transition(current,actor,action,expected_head):
    before=verified(current)
    if type(actor) is not str or type(action) is not str or type(expected_head) is not str:
        raise ValueError("invalid metadata request")
    stage=before["stage"]
    if actor!=OWNER:
        reason="ACTOR_DENIED"
    elif expected_head!=before["sha256"]:
        reason="STALE_METADATA_HEAD"
    elif stage==3 or action!=ACTIONS[stage]:
        reason="INVALID_LIFECYCLE_TRANSITION"
    else:
        reason=None
    after=before if reason else metadata(stage+1)
    return {"status":"DENY" if reason else "METADATA_TRANSITION_ONLY",
            "metadata":after,"audit":audit("LIFECYCLE_REVIEW",reason or "FIXTURE_METADATA_ONLY",before,after),
            "secret_resolved":False,"credential_loaded":False,"external_calls":0}

def inspect_access(current,actor,operation,generation):
    before=verified(current)
    if type(actor) is not str or type(operation) is not str or type(generation) is not int:
        raise ValueError("invalid access review")
    # No secret exists, even for an active fabricated generation or metadata owner.
    if operation!="inspect_metadata":
        reason="SECRET_ACCESS_OR_UNKNOWN_OPERATION_DENIED"
    elif actor not in (OWNER,AUDITOR):
        reason="ACTOR_DENIED"
    elif generation!=before["generation"]:
        reason="STALE_METADATA_GENERATION"
    else:
        reason=None
    return {"status":"DENY" if reason else "METADATA_INSPECTION_ONLY",
            "audit":audit("ACCESS_REVIEW",reason or "FIXTURE_METADATA_ONLY",before,before),
            "secret_resolved":False,"credential_loaded":False,"external_calls":0}

def qualification():
    rows=[]
    def record(name,result,expected):
        if result["status"]!=expected or result["secret_resolved"] or result["credential_loaded"]:
            raise RuntimeError("metadata fixture mismatch")
        rows.append({"case":name,"status":expected,"audit":result["audit"]})
    a=metadata(0)
    for action in ACTIONS:
        result=transition(a,OWNER,action,a["sha256"])
        record(action,result,"METADATA_TRANSITION_ONLY")
        a=result["metadata"]
    for name,stage,actor,action,head in (
        ("worker_rotation",1,WORKER,"rotate",metadata(1)["sha256"]),
        ("auditor_revocation",2,AUDITOR,"revoke",metadata(2)["sha256"]),
        ("stale_head",2,OWNER,"revoke",metadata(1)["sha256"]),
        ("skip_registration",0,OWNER,"rotate",metadata(0)["sha256"]),
        ("post_revocation",3,OWNER,"register",metadata(3)["sha256"])):
        record(name,transition(metadata(stage),actor,action,head),"DENY")
    for name,stage,actor,op,generation,expected in (
        ("owner_metadata",1,OWNER,"inspect_metadata",1,"METADATA_INSPECTION_ONLY"),
        ("auditor_revoked_metadata",3,AUDITOR,"inspect_metadata",2,"METADATA_INSPECTION_ONLY"),
        ("worker_metadata",1,WORKER,"inspect_metadata",1,"DENY"),
        ("stale_generation",2,AUDITOR,"inspect_metadata",1,"DENY"),
        ("worker_resolution",1,WORKER,"resolve_secret",1,"DENY"),
        ("owner_resolution",1,OWNER,"resolve_secret",1,"DENY"),
        ("revoked_resolution",3,OWNER,"resolve_secret",2,"DENY")):
        record(name,inspect_access(metadata(stage),actor,op,generation),expected)
    body={"classification":"CREDENTIAL_METADATA_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"cases":rows,
          "accepted":sum(x["status"]!="DENY" for x in rows),
          "denied":sum(x["status"]=="DENY" for x in rows),
          "status":"PASS_METADATA_FIXTURES_ONLY","credential_loaded":False,
          "secret_resolved":False,"model_calls":0,"actual_api_spend":0,
          "economic_evaluations":0,"real_orders":0,"provider_connected":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else policy()))

if __name__=="__main__":
    main()
