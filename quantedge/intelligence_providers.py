"""Offline provider protocol for recorded synthetic specialist tasks.

No network transport, credentials, dynamically loaded providers or real inference.
"""
import argparse
import json
from pathlib import Path
from typing import Protocol

from .experiment_registry import canonical,digest
from .intelligence_capabilities import expected_product,validate_output,exact
from .intelligence_messaging import verified_state
from .intelligence_portability import verify
from .intelligence_specialists import run

CLASSIFICATION="SYNTHETIC_OFFLINE_PROVIDER_REHEARSAL_ONLY"
PROVIDER="fixture-mock-v1"
MAX_BYTES=16384

class Provider(Protocol):
    def complete(self,request: bytes) -> bytes:
        """Return a bounded structured response to a reviewed request."""

def encode(value):
    raw=canonical(value).encode()
    if not 0<len(raw)<=MAX_BYTES:
        raise ValueError("provider envelope exceeds bound")
    return raw

def decode(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES:
        raise ValueError("bounded provider bytes required")
    try:
        obj=json.loads(raw)
        if type(obj) is not dict or encode(obj)!=raw:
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

class FixtureMock:
    """Trusted built-in reference; never interprets prompts or executes tools."""
    def complete(self,request: bytes) -> bytes:
        req=decode(request)
        if req.get("provider")!=PROVIDER or req.get("schema")!=1:
            raise PermissionError("provider request denied")
        body={k:v for k,v in req.items() if k!="sha256"}
        if req.get("sha256")!=digest(body):
            raise ValueError("request fingerprint mismatch")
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
