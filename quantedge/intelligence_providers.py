"""Offline provider protocol for recorded synthetic specialist tasks.

No network transport, credentials, dynamically loaded providers or real inference.
"""
import argparse
import json
import re
from pathlib import Path
from typing import Protocol

from .experiment_registry import canonical,digest
from .intelligence_capabilities import expected_product,validate_output,exact
from .intelligence_messaging import verified_state
from .intelligence_portability import verify
from .intelligence_specialists import run
from .intelligence_architecture import rehearse,SCENARIOS,BY_NAME
from .intelligence_checkpoint import view,validate,cancel_receipt

CLASSIFICATION="SYNTHETIC_OFFLINE_PROVIDER_REHEARSAL_ONLY"
PROVIDER="fixture-mock-v1"
MAX_BYTES=16384

class Provider(Protocol):
    def complete(self,request: bytes) -> bytes:
        """Return a bounded structured response to a reviewed request."""

MAX_DEPTH=8
MAX_NODES=512
MAX_MEMBERS=32
MAX_STRING=256
MAX_INTEGER=1000000

def check_values(value):
    """Accept only the bounded, printable ASCII fixture JSON vocabulary."""
    count=0
    def visit(v,depth):
        nonlocal count
        count+=1
        if count>MAX_NODES or depth>MAX_DEPTH:
            raise ValueError("provider envelope complexity exceeded")
        if type(v) is dict:
            if len(v)>MAX_MEMBERS:
                raise ValueError("too many provider fields")
            for key,item in v.items():
                if type(key) is not str:
                    raise ValueError("provider object keys must be strings")
                visit(key,depth+1)
                visit(item,depth+1)
        elif type(v) is list:
            if len(v)>MAX_MEMBERS:
                raise ValueError("provider array exceeds bound")
            for item in v:
                visit(item,depth+1)
        elif type(v) is str:
            if len(v)>MAX_STRING or any(not 32<=ord(c)<=126 for c in v):
                raise ValueError("unsupported provider string")
        elif type(v) is int:
            if not -MAX_INTEGER<=v<=MAX_INTEGER:
                raise ValueError("provider integer exceeds bound")
        elif v is not None and type(v) is not bool:
            raise ValueError("unsupported provider value type")
    if type(value) is not dict:
        raise ValueError("provider object required")
    visit(value,0)

def encode(value):
    check_values(value)
    raw=canonical(value).encode("utf-8")
    if not 0<len(raw)<=MAX_BYTES:
        raise ValueError("provider envelope exceeds bound")
    return raw

def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate provider field")
        result[key]=value
    if len(result)>MAX_MEMBERS:
        raise ValueError("too many provider fields")
    return result

def integer(text):
    if len(text)>8:
        raise ValueError("provider integer exceeds bound")
    value=int(text)
    if abs(value)>MAX_INTEGER:
        raise ValueError("provider integer exceeds bound")
    return value

def unsupported_number(text):
    raise ValueError("unsupported provider number")

def preflight(text):
    # Bound nesting before json.loads; braces inside strings do not count.
    depth=0
    quoted=False
    escaped=False
    for char in text:
        if quoted:
            if escaped:
                escaped=False
            elif char=="\\":
                escaped=True
            elif char=='"':
                quoted=False
        elif char=='"':
            quoted=True
        elif char in "[{":
            depth+=1
            if depth>MAX_DEPTH:
                raise ValueError("provider nesting exceeds bound")
        elif char in "]}":
            depth-=1
            if depth<0:
                raise ValueError("invalid provider nesting")
    if depth or quoted:
        raise ValueError("incomplete provider document")

def decode(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES:
        raise ValueError("bounded provider bytes required")
    try:
        text=raw.decode("utf-8",errors="strict")
        preflight(text)
        obj=json.loads(text,object_pairs_hook=unique_object,parse_int=integer,
                       parse_float=unsupported_number,parse_constant=unsupported_number)
        if encode(obj)!=raw:
            raise ValueError("noncanonical provider envelope")
    except (TypeError,UnicodeError,RecursionError) as exc:
        raise ValueError("invalid provider envelope") from exc
    return obj

def prepare(state,role):
    state=verified_state(state)
    if type(role) is not str:
        raise ValueError("role name required")
    report=run(state)
    rows=report["outputs"]
    index=next((i for i,row in enumerate(rows) if row["role"]==role),None)
    if index is None or rows[index]["status"]=="NOT_ROUTED":
        raise PermissionError("role has no recorded specialist product")
    row=rows[index]
    prior=rows[:index]
    body={"schema":1,"provider":PROVIDER,"task_sha256":report["task_sha256"],
          "checkpoint_sha256":state["sha256"],"scenario":state["task"]["scenario"],
          "checkpoint_status":state["status"],"role":role,"action":row["action"],
          "product_type":row["product"],"route_status":row["status"],
          "route_receipt_sha256":row["route_receipt_sha256"],
          "parent_output_sha256":row["input_output_sha256"],
          "prior_summary":[{"role":r["role"],"status":r["status"]} for r in prior] if role=="MONITOR" else []}
    return dict(body,sha256=digest(body)),row,prior

def validate_request(request):
    """Recover the exact reviewed fixture prefix; hashes alone grant no authority."""
    keys={"schema","provider","task_sha256","checkpoint_sha256","scenario",
          "checkpoint_status","role","action","product_type","route_status",
          "route_receipt_sha256","parent_output_sha256","prior_summary","sha256"}
    check_values(request)
    if set(request)!=keys or not exact(request["schema"],1) or request["provider"]!=PROVIDER:
        raise PermissionError("provider request denied")
    for key in ("task_sha256","checkpoint_sha256","route_receipt_sha256","sha256"):
        if type(request[key]) is not str or not re.fullmatch("[0-9a-f]{64}",request[key]):
            raise ValueError("invalid request fingerprint")
    if request["sha256"]!=digest({k:v for k,v in request.items() if k!="sha256"}):
        raise ValueError("request fingerprint mismatch")
    scenario,role=request["scenario"],request["role"]
    if type(scenario) is not str or scenario not in SCENARIOS or type(role) is not str or role not in BY_NAME:
        raise PermissionError("unreviewed fixture role")
    plan=rehearse(scenario)
    if request["task_sha256"]!=digest(plan["task"]):
        raise ValueError("request task mismatch")
    for cursor in range(len(plan["events"])+1):
        events=plan["events"][:cursor]
        candidates=[events]
        if cursor<len(plan["events"]):
            candidates.append(events+[cancel_receipt(plan,events)])
        for prefix in candidates:
            state=view(plan,prefix,validate(plan,prefix))
            if state["sha256"]==request["checkpoint_sha256"]:
                expected,_,_=prepare(state,role)
                if not exact(request,expected):
                    raise PermissionError("request differs from reviewed fixture")
                return expected
    raise PermissionError("unknown fixture checkpoint")

class FixtureMock:
    """Trusted built-in reference; never interprets prompts or executes tools."""
    def complete(self,request: bytes) -> bytes:
        req=validate_request(decode(request))
        product=expected_product(req["role"],req["scenario"],
                                 req["prior_summary"],req["checkpoint_status"])
        response={"schema":1,"provider":PROVIDER,"request_sha256":req["sha256"],
                  "product":product,"external_model_calls":0,"usage_measured":False}
        return encode(dict(response,sha256=digest(response)))

def select_provider(name: str) -> Provider:
    if type(name) is not str or name!=PROVIDER:
        raise PermissionError("external or unknown provider disabled")
    return FixtureMock()

def validate_response(state,role,request,response):
    expected,row,prior=prepare(state,role)
    check_values(request)
    if not exact(request,expected):
        raise ValueError("provider request differs from verified checkpoint")
    result=decode(response)
    keys={"schema","provider","request_sha256","product","external_model_calls","usage_measured","sha256"}
    if set(result)!=keys or not exact(result["schema"],1) or result["provider"]!=PROVIDER or result["request_sha256"]!=expected["sha256"]:
        raise ValueError("response envelope identity mismatch")
    if not exact(result["external_model_calls"],0) or result["usage_measured"] is not False:
        raise PermissionError("offline provider usage claim denied")
    if result["sha256"]!=digest({k:v for k,v in result.items() if k!="sha256"}):
        raise ValueError("response fingerprint mismatch")
    validate_output(role,row["action"],expected["scenario"],row["status"],result["product"],
                    prior=prior,checkpoint_status=expected["checkpoint_status"])
    if not exact(result["product"],row["output"]):
        raise ValueError("response differs from specialist reference")
    return result

def rehearse_provider(state,role,provider=PROVIDER):
    # Only the built-in provider can be selected through this entry point.
    adapter=select_provider(provider)
    request,_,_=prepare(state,role)
    response=validate_response(state,role,request,adapter.complete(encode(request)))
    body={"classification":CLASSIFICATION,"request":request,"response":response,
          "mock_invocations":1,"model_calls":0,"economic_evaluations":0,"real_orders":0,
          "holdout_accessed":False,"research_admission":False,"production_admission":False,
          "provider_connected":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkpoint",type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--role",required=True)
    p.add_argument("--provider",default=PROVIDER,choices=(PROVIDER,))
    a=p.parse_args()
    print(canonical(rehearse_provider(verify(a.checkpoint,a.sha256),a.role,a.provider)))

if __name__=="__main__":
    main()
