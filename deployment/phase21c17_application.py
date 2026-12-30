"""Actual offline integration application, bound to the reviewed C16 private network.

Neither hosted fixture nor owner-mode invocation admits actual providers.
Each dispatch must present the external network digest, pass role/host
preflight and commit through the native/floor reconciled authority.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c16_network as x
from quantedge import provider_integration as p
from quantedge.provider_adapter import configuration
from quantedge.intelligence_providers import encode
from quantedge.intelligence_checkpoint import connect

require=b.require
CLASS="QE21C17_NETWORK_OFFLINE_APPLICATION_OBSERVATION_ONLY"
ACTIONS=("create","invoke","legacy","loopback")
FIELDS=("classification","scope","action","ledger","task","epoch","version","status",
        "before_pin","after_pin","before_attempts","after_attempts","dispatch","result",*b.AUTHORITY)

def app(root,pin,role,action,ledger,task,epoch,version,attest=None):
    require(role in ("source","destination") and ledger in ("primary","replica") and action in ACTIONS,"application role/action/ledger")
    scope=p.managed_scope(root,role,network_pin=pin,attest=attest)
    cfg=configuration();policy=p.policy(managed=True,network=True)
    a.private_dir(root/role)
    path=root/role/(ledger+".db")
    if action=="create":
        p.create(path,managed=scope);return None
    before=p.snapshot(path,policy["sha256"]);result=None
    try:
        if action=="legacy":
            result=p.invoke(path,policy["sha256"],encode(cfg),cfg["sha256"],task)
        elif action=="loopback":
            result=p.invoke_managed(path,policy["sha256"],encode(cfg),cfg["sha256"],task,
                                    root=root,role=role,epoch=epoch,version=version)
        else:
            result=p.invoke_managed(path,policy["sha256"],encode(cfg),cfg["sha256"],task,
                                    root=root,role=role,epoch=epoch,version=version,network_pin=pin,attest=attest)
        status="RECONCILED_FIXTURE"
        require(result["status"]==status and result["worker_status"]=="SUCCEEDED","actual offline worker result")
    except PermissionError:
        status="DENIED"
    after=p.snapshot(path,policy["sha256"])
    with closing(connect(path)) as db:
        dispatch=[json.loads(row[0]) for row in db.execute("SELECT event FROM managed_dispatch ORDER BY seq")]
    body={"classification":CLASS,"scope":scope,"action":action,"ledger":ledger,"task":task,
          "epoch":epoch,"version":version,"status":status,"before_pin":a.digest(before),"after_pin":a.digest(after),
          "before_attempts":before["ledger"]["charged"]["attempts"],"after_attempts":after["ledger"]["charged"]["attempts"],
          "dispatch":dispatch,"result":result,**b.AUTHORITY}
    require(a.cert_pin(root/role/"leaf.pem")==a.read(root/"public/config.json")["clients"][role]["cert_pin"],"observation signer leaf")
    return o.signed(root/role,body)

def verify_observation(row,cert,c,f,t):
    with tempfile.TemporaryDirectory() as tmp:
        pub=Path(tmp)/"public.pem"
        pub.write_bytes(subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"],timeout=10))
        body=o.verify_signed(pub,row,FIELDS)
    scope=body["scope"];role=scope["role"]
    require(scope==p.network_scope(c,f,t,role) and a.cert_pin(cert)==c["clients"][role]["cert_pin"],"application identity binding")
    require(body["classification"]==CLASS and all(type(body[k]) is type(v) and body[k]==v for k,v in b.AUTHORITY.items()),"application scope")
    require(body["ledger"] in ("primary","replica") and body["action"] in ACTIONS[1:] and
            type(body["task"]) is int and 0<=body["task"]<4 and
            type(body["epoch"]) is int and 1<=body["epoch"]<=3 and type(body["version"]) is int and body["version"]>0
            and all(a.pin(body[k]) for k in ("before_pin","after_pin"))
            and type(body["before_attempts"]) is int and type(body["after_attempts"]) is int
            and 0<=body["before_attempts"]<=body["after_attempts"]<=2,"observation shape")
    require(type(body["dispatch"]) is list and len(body["dispatch"])==body["after_attempts"],"application dispatch inventory")
    if body["status"]=="DENIED":
        require(body["before_pin"]==body["after_pin"] and body["before_attempts"]==body["after_attempts"]
                and body["result"] is None,"denial mutated ledger")
    else:
        result=body["result"]
        require(body["action"]=="invoke" and body["status"]=="RECONCILED_FIXTURE"
                and body["after_attempts"]==body["before_attempts"]+1
                and result["classification"]=="INTEGRATED_FIXTURE_OUTCOME_ONLY"
                and result["task"]==body["task"] and result["policy_sha256"]==p.policy(managed=True,network=True)["sha256"]
                and result["worker_status"]=="SUCCEEDED" and result["status"]=="RECONCILED_FIXTURE"
                and all(result[k]==v for k,v in {"model_calls":0,"actual_api_spend":0,"credential_loaded":False,
                    "economic_evaluations":0,"real_orders":0,"production_admission":False,"research_admission":False,
                    "release_authorized":False,"workflow_advanced":False}.items())
                and result["sha256"]==p.digest({k:v for k,v in result.items() if k!="sha256"}),"application outcome")
        p.validate_managed_record(scope,p.policy(managed=True,network=True),{"task":body["task"]},body["dispatch"][-1])
        req=p.managed_request(scope,p.policy(managed=True,network=True)["sha256"],body["task"],body["epoch"],body["version"])
        require(body["dispatch"][-1]["request"]==a.public_request(req),"exact successful request")
    return body

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=ACTIONS);parser.add_argument("--root",required=True,type=Path)
    parser.add_argument("--pin",required=True);parser.add_argument("--role",choices=("source","destination"),required=True)
    parser.add_argument("--ledger",choices=("primary","replica"),default="primary")
    parser.add_argument("--task",type=int,choices=range(4),default=0)
    parser.add_argument("--epoch",type=int,default=1);parser.add_argument("--version",type=int,default=1)
    parser.add_argument("--attest")
    args=parser.parse_args()
    try:
        row=app(args.root,args.pin,args.role,args.action,args.ledger,args.task,args.epoch,args.version,args.attest)
        if row is not None:print(b.encoded(row).decode(),end="")
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        print("BLOCKED: "+type(exc).__name__,file=sys.stderr);sys.exit(3)
if __name__=="__main__":main()
