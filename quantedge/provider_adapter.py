"""Pinned offline adapter configuration; no external transport or credential loading."""
import argparse
from copy import deepcopy
from .experiment_registry import canonical,digest
from .intelligence_capabilities import exact
from .intelligence_architecture import architecture
from .intelligence_providers import (PROVIDER,MAX_BYTES,encode,decode,prepare,
                                     select_provider,validate_response)
from .provider_readiness import requirements,state,rejects,hash_bytes

def configuration():
    body={"schema":1,"classification":"OFFLINE_PROVIDER_ADAPTER_CONFIGURATION",
          "requirements_sha256":requirements()["sha256"],
          "architecture_sha256":architecture()["sha256"],
          "provider":PROVIDER,"model":"deterministic-reference-v1",
          "transport":"in_process_fixture","endpoint":None,"credential_reference":None,
          "request_limit_bytes":MAX_BYTES,"response_limit_bytes":MAX_BYTES,
          "external_calls_ceiling":0,"actual_spend_ceiling":0,
          "automatic_retry":False,"automatic_fallback":False,
          "tool_execution":False,"market_data_access":False,"holdout_access":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False}
    return dict(body,sha256=digest(body))

def validate_configuration(raw,expected_sha256):
    """Only the exact built-in profile is accepted, never a user-selected endpoint."""
    expected=configuration()
    if type(expected_sha256) is not str or expected_sha256!=expected["sha256"]:
        raise PermissionError("unreviewed adapter configuration fingerprint")
    obj=decode(raw)
    if not exact(obj,expected):
        raise PermissionError("unreviewed adapter configuration")
    return expected

def describe(raw,expected_sha256):
    c=validate_configuration(raw,expected_sha256)
    body={"classification":"OFFLINE_ADAPTER_DESCRIPTOR_ONLY",
          "configuration_sha256":c["sha256"],"provider":c["provider"],
          "model":c["model"],"transport":c["transport"],
          "interface":"existing_Provider_complete_bytes_to_bytes",
          "provider_connected":False,"credential_loaded":False,
          "network_transport_available":False,"external_model_calls":0,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def rehearse_adapter(raw,expected_sha256,checkpoint,role):
    """Single deterministic fixture call; not the persistent invocation ledger."""
    c=validate_configuration(raw,expected_sha256)
    request,_,_=prepare(checkpoint,role)
    request_raw=encode(request)
    if len(request_raw)>c["request_limit_bytes"]:
        raise ValueError("fixture request exceeds configured limit")
    response_raw=select_provider(c["provider"]).complete(request_raw)
    if type(response_raw) is not bytes or len(response_raw)>c["response_limit_bytes"]:
        raise ValueError("fixture response exceeds configured limit")
    response=validate_response(checkpoint,role,request,response_raw)
    body={"classification":"CONFIGURED_OFFLINE_ADAPTER_REHEARSAL_ONLY",
          "configuration_sha256":c["sha256"],"request_sha256":request["sha256"],
          "response_sha256":response["sha256"],
          "request_bytes_sha256":hash_bytes(request_raw),
          "response_bytes_sha256":hash_bytes(response_raw),
          "request_bytes":len(request_raw),"response_bytes":len(response_raw),
          "fixture_invocations":1,"persistent_reservation_created":False,
          "provider_connected":False,"credential_loaded":False,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def qualification():
    c=configuration()
    raw=encode(c)
    sha=c["sha256"]
    s=state("nominal")
    cases=[]
    for label,checkpoint,role in (("nominal",s,"SUPERVISOR"),
                                  ("cancelled",state("nominal",3,True),"MONITOR"),
                                  ("veto",state("risk_veto"),"RISK")):
        result=rehearse_adapter(raw,sha,checkpoint,role)
        cases.append({"case":label,"status":"ACCEPT","result":result})
    changes=(("provider","external-disabled"),("model","unreviewed-model"),
             ("transport","external"),("endpoint","unreviewed-endpoint"),
             ("credential_reference","unreviewed-reference"),
             ("request_limit_bytes",MAX_BYTES+1),("response_limit_bytes",MAX_BYTES+1),
             ("external_calls_ceiling",1),("actual_spend_ceiling",1),
             ("automatic_retry",True),("automatic_fallback",True),
             ("tool_execution",True),("market_data_access",True),("holdout_access",True),
             ("research_admission",True),("schema",True),("extra_field","unexpected"))
    for key,value in changes:
        bad=deepcopy(c)
        bad[key]=value
        bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
        rejects(lambda:rehearse_adapter(encode(bad),sha,s,"SUPERVISOR"),PermissionError)
        cases.append({"case":"changed_"+key,"status":"DENY"})
    for label,config,fingerprint in (("wrong_fingerprint",raw,"0"*64),
                                    ("noncanonical",raw+b" ",sha),
                                    ("malformed",b"{",sha),
                                    ("oversized",b"x"*(MAX_BYTES+1),sha)):
        rejects(lambda:rehearse_adapter(config,fingerprint,s,"SUPERVISOR"),(ValueError,PermissionError))
        cases.append({"case":label,"status":"DENY"})
    rejects(lambda:rehearse_adapter(raw,sha,state("data_gap"),"EXECUTION"),PermissionError)
    cases.append({"case":"unrouted_role","status":"DENY"})
    body={"classification":"ADAPTER_CONFIGURATION_FIXTURE_QUALIFICATION_ONLY",
          "configuration_sha256":sha,"descriptor":describe(raw,sha),"cases":cases,
          "accepted":sum(x["status"]=="ACCEPT" for x in cases),
          "denied":sum(x["status"]=="DENY" for x in cases),
          "status":"PASS_OFFLINE_ADAPTER_FIXTURES_ONLY","model_calls":0,"actual_api_spend":0,
          "economic_evaluations":0,"real_orders":0,"provider_connected":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else configuration()))

if __name__=="__main__":
    main()
