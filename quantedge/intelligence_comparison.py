"""Bounded offline response-profile comparison, not real model benchmarking."""
import argparse
import hashlib
from pathlib import Path

from .experiment_registry import canonical,digest
from .intelligence_providers import prepare,encode,decode,validate_response,MAX_BYTES
from .intelligence_invocations import execute
from .intelligence_budget import usage,DEFAULT_LIMITS,zero
from .intelligence_portability import verify

CLASSIFICATION="SYNTHETIC_PROVIDER_PROFILE_COMPARISON_ONLY"
PROFILES=("reference","agreement","disagreement","capability_violation","invalid","timeout","failure")

def compare(state,role,limits=None):
    limits=dict(DEFAULT_LIMITS if limits is None else limits)
    if set(limits)!=set(DEFAULT_LIMITS) or any(type(v) is not int or not 0<=v<=DEFAULT_LIMITS[k] for k,v in limits.items()):
        raise ValueError("invalid comparison ceilings")
    request,row,_=prepare(state,role)
    charge=usage(len(encode(request)),MAX_BYTES)
    charged=zero()
    records=[]
    previous=digest({"classification":CLASSIFICATION,"request_sha256":request["sha256"],"limits":limits})
    for profile in PROFILES:
        status="BUDGET_DENIED"
        response=None
        observed=None
        if all(charged[k]+charge[k]<=limits[k] for k in charge):
            for k in charge:
                charged[k]+=charge[k]
            mode=profile if profile in ("invalid","timeout","failure") else "normal"
            status,raw=execute({"request":request,"fault_mode":mode,"deadline_ms":200 if mode=="timeout" else 3000})
            if status=="SUCCEEDED":
                if profile in ("disagreement","capability_violation"):
                    obj=decode(raw)
                    if profile=="disagreement":
                        obj["product"]={}
                    else:
                        obj["product"]["execution_authorized"]=True
                    obj["sha256"]=digest({k:v for k,v in obj.items() if k!="sha256"})
                    raw=encode(obj)
                observed=hashlib.sha256(raw).hexdigest()
                try:
                    response=validate_response(state,role,request,raw)
                except (ValueError,PermissionError):
                    status="INVALID_RESPONSE"
            if status!="SUCCEEDED":
                response=None
        body={"sequence":len(records)+1,"profile":profile,"request_sha256":request["sha256"],
              "status":status,"response_sha256":observed,"accepted_product":response["product"] if response else None,
              "reserved":zero() if status=="BUDGET_DENIED" else dict(charge),"previous":previous}
        previous=digest(body)
        records.append(dict(body,sha256=previous))
    accepted=[r for r in records if r["status"]=="SUCCEEDED"]
    result={"classification":CLASSIFICATION,"request":request,"limits":limits,
            "charged":charged,"remaining":{k:limits[k]-charged[k] for k in limits},
            "records":records,"head":previous,"accepted_count":len(accepted),
            "accepted_products_agree":len(accepted)>=2 and all(r["accepted_product"]==row["output"] for r in accepted),
            "comparison_complete":all(r["status"]!="BUDGET_DENIED" for r in records),
            "model_calls":0,"actual_api_spend":0,"real_orders":0,"economic_evaluations":0,
            "research_admission":False,"production_admission":False,"holdout_accessed":False,
            "automatic_fallback":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkpoint",type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--role",required=True)
    p.add_argument("--max-attempts",type=int,default=7)
    a=p.parse_args()
    print(canonical(compare(verify(a.checkpoint,a.sha256),a.role,{**DEFAULT_LIMITS,"attempts":a.max_attempts})))

if __name__=="__main__":
    main()
