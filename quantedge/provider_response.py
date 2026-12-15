"""Fail-closed response review for the pinned offline provider, never a transport."""
import argparse
from copy import deepcopy
from .experiment_registry import canonical,digest
from .intelligence_architecture import SCENARIOS
from .intelligence_specialists import run
from .intelligence_providers import (MAX_BYTES,PROVIDER,prepare,encode,decode,
                                     select_provider,validate_response)
from .provider_adapter import configuration,validate_configuration
from .provider_expenditure import policy as expenditure_policy
from .provider_readiness import state,hash_bytes,reseal

def policy():
    body={"classification":"OFFLINE_RESPONSE_BOUNDARY_POLICY_ONLY",
          "configuration_sha256":configuration()["sha256"],
          "expenditure_policy_sha256":expenditure_policy()["sha256"],
          "request_limit_bytes":MAX_BYTES,"response_limit_bytes":MAX_BYTES,
          "required_binding":"EXACT_VERIFIED_CHECKPOINT_REQUEST",
          "product_validation":"EXACT_EXISTING_SPECIALIST_CAPABILITY_CONTRACT",
          "rejected_input_retained":False,"accepted_product_is_authority":False,
          "automatic_retry":False,"automatic_fallback":False,
          "actual_calls_ceiling":0,"actual_spend_ceiling":0,
          "provider_connected":False,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def review(config_raw,config_sha256,checkpoint,role,request_raw,response_raw):
    """Return a bounded receipt; rejected input is not echoed or accepted as instructions."""
    reason=None
    req=None
    result=None
    route=None
    try:
        c=validate_configuration(config_raw,config_sha256)
    except (PermissionError,ValueError):
        reason="CONFIGURATION_DENIED"
    if reason is None:
        try:
            req,row,_=prepare(checkpoint,role)
            route=row["status"]
        except (PermissionError,ValueError):
            reason="CHECKPOINT_OR_ROLE_DENIED"
    if reason is None:
        if type(request_raw) is not bytes or request_raw!=encode(req):
            reason="REQUEST_BINDING_DENIED"
    if reason is None:
        if type(response_raw) is not bytes or not 0<len(response_raw)<=c["response_limit_bytes"]:
            reason="RESPONSE_BOUND_DENIED"
        else:
            try:
                result=validate_response(checkpoint,role,req,response_raw)
            except PermissionError:
                reason="CAPABILITY_OR_USAGE_DENIED"
            except ValueError:
                reason="RESPONSE_VALIDATION_DENIED"
    body={"classification":"OFFLINE_RESPONSE_REVIEW_ONLY",
          "policy_sha256":policy()["sha256"],
          "request_sha256":req["sha256"] if req is not None else None,
          "route_status":route,
          "response_sha256":result["sha256"] if result is not None else None,
          "accepted_product":result["product"] if result is not None else None,
          "accepted_response_bytes":len(response_raw) if result is not None else 0,
          "status":"DENY" if reason else "ACCEPT_FIXTURE_PRODUCT",
          "reason":reason,"workflow_advanced":False,"reservation_created":False,
          "provider_invoked":False,"execution_authorized":False,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def reference(checkpoint,role):
    req,_,_=prepare(checkpoint,role)
    raw=encode(req)
    return raw,select_provider(PROVIDER).complete(raw)

def qualification():
    c=configuration()
    config_raw=encode(c)
    sha=c["sha256"]
    rows=[]
    def record(name,category,result,expected):
        if result["status"]!=expected or result["workflow_advanced"] or result["execution_authorized"]:
            raise RuntimeError("response boundary mismatch: "+name)
        if expected=="DENY" and (result["accepted_product"] is not None or result["response_sha256"] is not None):
            raise RuntimeError("denied response escaped boundary")
        rows.append({"case":name,"category":category,"result":result})
    def check(name,category,s,role,request,response,expected,config=config_raw,head=sha):
        record(name,category,review(config,head,s,role,request,response),expected)
    for scenario in SCENARIOS:
        s=state(scenario)
        for row in run(s)["outputs"]:
            role=row["role"]
            label=scenario+"/"+role
            if row["status"]=="NOT_ROUTED":
                check(label,"unrouted",s,role,b"{}",b"{}","DENY")
                continue
            req,raw=reference(s,role)
            check(label,"routed_reference",s,role,req,raw,"ACCEPT_FIXTURE_PRODUCT")
            obj=decode(raw)
            obj["product"]["unreviewed_instruction"]="FABRICATED_UNAUTHORIZED_FIELD"
            check(label+"/extra","capability",s,role,req,reseal(obj),"DENY")
    for cursor in range(10):
        s=state("nominal",cursor,True)
        req,raw=reference(s,"MONITOR")
        check("cancel/"+str(cursor),"cancel_reference",s,"MONITOR",req,raw,"ACCEPT_FIXTURE_PRODUCT")
        obj=decode(raw)
        obj["product"]["cancelled"]=False
        check("cancel/"+str(cursor)+"/changed","cancel_mutation",s,"MONITOR",req,reseal(obj),"DENY")
    s=state("nominal")
    req,raw=reference(s,"SUPERVISOR")
    malformed=(("empty",b""),("nonbytes",bytearray(raw)),("oversized",b"x"*(MAX_BYTES+1)),
               ("duplicate",b'{"schema":1,"schema":1}'),("whitespace",raw+b" "),
               ("malformed",b"{"),("utf8",bytes([255])),("nonfinite",b'{"schema":NaN}'),
               ("float",b'{"schema":1.0}'),("nesting",b"["*10+b"]"*10),
               ("nonascii",'{"x":"é"}'.encode()),("members",canonical({str(i):i for i in range(33)}).encode()))
    for name,bad in malformed:
        check(name,"malformed",s,"SUPERVISOR",req,bad,"DENY")
    _,foreign=reference(s,"MARKET_INTELLIGENCE")
    _,other=reference(state("data_gap"),"SUPERVISOR")
    changed=decode(req)
    changed["action"]="unreviewed-action"
    check("cross_role","binding",s,"SUPERVISOR",req,foreign,"DENY")
    check("cross_checkpoint","binding",s,"SUPERVISOR",req,other,"DENY")
    check("changed_request","binding",s,"SUPERVISOR",reseal(changed),raw,"DENY")
    check("wrong_configuration","binding",s,"SUPERVISOR",req,raw,"DENY",head="0"*64)
    bad=decode(raw)
    bad["external_model_calls"]=1
    check("false_usage","binding",s,"SUPERVISOR",req,reseal(bad),"DENY")
    bad=decode(raw)
    bad["sha256"]="0"*64
    check("bad_response_digest","binding",s,"SUPERVISOR",req,encode(bad),"DENY")
    counts={key:sum(x["category"]==key for x in rows) for key in
            ("routed_reference","capability","unrouted","cancel_reference","cancel_mutation","malformed","binding")}
    if counts!={"routed_reference":26,"capability":26,"unrouted":14,"cancel_reference":10,
                "cancel_mutation":10,"malformed":12,"binding":6}:
        raise RuntimeError("response coverage mismatch")
    body={"classification":"RESPONSE_BOUNDARY_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"cases":rows,"counts":counts,
          "accepted":sum(x["result"]["status"]=="ACCEPT_FIXTURE_PRODUCT" for x in rows),
          "denied":sum(x["result"]["status"]=="DENY" for x in rows),
          "status":"PASS_RESPONSE_BOUNDARY_FIXTURES_ONLY","provider_connected":False,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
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
