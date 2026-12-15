"""One-shot offline fixture invocation lifecycle. No real inference or retries."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory,TemporaryFile
import time

from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import read_checkpoint,verify_bytes,publish_file
from .intelligence_providers import prepare,encode,validate_response,select_provider,PROVIDER,MAX_BYTES

CLASSIFICATION="SYNTHETIC_ONE_SHOT_INVOCATION_ONLY"
MODES=("normal","timeout","failure","invalid","oversized")
FAILURES=("TIMED_OUT","PROCESS_FAILED","INVALID_RESPONSE","OUTPUT_LIMIT","LAUNCH_FAILED","INTERRUPTED")
MIN_DEADLINE=100
MAX_DEADLINE=10000

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def policy(raw,checkpoint_sha256,role,deadline_ms,mode):
    state=verify_bytes(raw,checkpoint_sha256)
    if type(deadline_ms) is not int or not MIN_DEADLINE<=deadline_ms<=MAX_DEADLINE:
        raise ValueError("invalid fixture deadline")
    if type(mode) is not str or mode not in MODES:
        raise ValueError("invalid fixture fault mode")
    request,_,_=prepare(state,role)
    body={"classification":CLASSIFICATION,"checkpoint_export_sha256":checkpoint_sha256,
          "request":request,"deadline_ms":deadline_ms,"fault_mode":mode,
          "attempt_limit":1,"automatic_retry":False,"automatic_fallback":False}
    return state,dict(body,sha256=digest(body))

def started(config):
    body={"sequence":1,"status":"STARTED","policy_sha256":config["sha256"],
          "previous":config["sha256"],"attempt":1}
    return dict(body,sha256=digest(body))

def outcome(config,status,response):
    if status not in ("SUCCEEDED",*FAILURES):
        raise ValueError("unknown invocation outcome")
    body={"sequence":2,"status":status,"policy_sha256":config["sha256"],
          "previous":started(config)["sha256"],"attempt":1,
          "response_sha256":sha(response) if response is not None else None,
          "response_bytes":len(response) if response is not None else 0}
    return dict(body,sha256=digest(body))

def read(db,expected_policy_sha256):
    if type(expected_policy_sha256) is not str or not re.fullmatch("[0-9a-f]{64}",expected_policy_sha256):
        raise ValueError("expected invocation policy fingerprint required")
    meta=db.execute("SELECT checkpoint,config FROM fixture LIMIT 2").fetchall()
    if len(meta)!=1:
        raise ValueError("invalid invocation fixture")
    raw,stored=meta[0]
    config=json.loads(stored)
    state,expected=policy(raw,config["checkpoint_export_sha256"],config["request"]["role"],
                          config["deadline_ms"],config["fault_mode"])
    if stored!=canonical(expected) or expected["sha256"]!=expected_policy_sha256:
        raise ValueError("invocation policy mismatch")
    rows=db.execute("SELECT seq,receipt,response FROM invocation_event ORDER BY seq LIMIT 3").fetchall()
    if len(rows)>2:
        raise ValueError("excess invocation events")
    events=[]
    response=None
    if rows:
        seq,receipt,blob=rows[0]
        first=started(expected)
        if seq!=1 or receipt!=canonical(first) or blob is not None:
            raise ValueError("invalid invocation reservation")
        events.append(first)
    if len(rows)==2:
        seq,receipt,blob=rows[1]
        item=json.loads(receipt)
        status=item["status"]
        if status=="SUCCEEDED":
            if type(blob) is not bytes or len(blob)>MAX_BYTES:
                raise ValueError("invalid stored response")
            response=validate_response(state,expected["request"]["role"],expected["request"],blob)
            if expected["fault_mode"]!="normal":
                raise ValueError("fault fixture cannot succeed")
        elif blob is not None:
            raise ValueError("failed invocation cannot retain a product")
        second=outcome(expected,status,blob)
        if seq!=2 or receipt!=canonical(second):
            raise ValueError("invalid invocation outcome")
        events.append(second)
    body={"classification":CLASSIFICATION,"policy":expected,"events":events,
          "cursor":len(events),"head":events[-1]["sha256"] if events else expected["sha256"],
          "status":events[-1]["status"] if events else "READY",
          "attempts_reserved":int(bool(events)),"response":response,
          "automatic_retry":False,"automatic_fallback":False,"model_calls":0,
          "economic_evaluations":0,"real_orders":0,"holdout_accessed":False,
          "research_admission":False,"production_admission":False,"promotion":"BLOCKED"}
    return state,body

def create(checkpoint,destination,checkpoint_sha256,role,deadline_ms=3000,mode="normal"):
    raw=read_checkpoint(checkpoint)
    _,config=policy(raw,checkpoint_sha256,role,deadline_ms,mode)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-invocation-",dir=destination.parent) as tmp:
        p=Path(tmp)/"invocation.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(checkpoint BLOB NOT NULL,config TEXT NOT NULL)")
            db.execute("CREATE TABLE invocation_event(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL,response BLOB)")
            db.execute("INSERT INTO fixture VALUES(?,?)",(raw,canonical(config)))
            result=read(db,config["sha256"])[1]
        if any(Path(str(p)+s).exists() for s in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return result

def snapshot(path,policy_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,policy_sha256)[1]

def reserve(path,policy_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        state,before=read(db,policy_sha256)
        if before["status"]!="READY":
            raise PermissionError("invocation already reserved; retry denied")
        row=started(before["policy"])
        db.execute("INSERT INTO invocation_event VALUES(?,?,NULL)",(1,canonical(row)))
        return state,read(db,policy_sha256)[1]

def finish(path,policy_sha256,expected_head,status,response=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        _,before=read(db,policy_sha256)
        if before["status"]!="STARTED" or before["head"]!=expected_head:
            raise PermissionError("invocation no longer owns completion")
        row=outcome(before["policy"],status,response)
        db.execute("INSERT INTO invocation_event VALUES(?,?,?)",(2,canonical(row),response))
        return read(db,policy_sha256)[1]

def worker(mode,profile=None):
    # Only trusted built-in fixture code. No arbitrary provider or command input.
    import resource
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_BYTES+1,MAX_BYTES+1))
    raw=sys.stdin.buffer.read(MAX_BYTES+1)
    if mode=="timeout":
        time.sleep(60)
    elif mode=="failure":
        raise SystemExit(7)
    elif mode=="invalid":
        sys.stdout.buffer.write(b'{"invalid":true}')
        return
    elif mode=="oversized":
        sys.stdout.buffer.write(b"x"*(MAX_BYTES+1))
        return
    elif mode!="normal":
        raise ValueError("unknown worker fixture")
    if profile is None:
        chosen=select_provider(PROVIDER)
    else:
        from .agent_profiles import adapter
        chosen=adapter(profile)
    sys.stdout.buffer.write(chosen.complete(raw))

def worker_command(config):
    # Construct the complete argument vector; never overwrite interpreter flags.
    program="import sys;sys.path.insert(0,sys.argv[1]);from quantedge.intelligence_invocations import worker;worker(sys.argv[2])"
    arguments=[str(Path(__file__).resolve().parent.parent),config["fault_mode"]]
    if "profile" in config:
        from .agent_profiles import PROFILES
        if config["profile"] not in PROFILES:raise PermissionError("unknown offline adapter")
        program="import sys;sys.path.insert(0,sys.argv[1]);from quantedge.intelligence_invocations import worker;worker(sys.argv[2],sys.argv[3])"
        arguments.append(config["profile"])
    return [sys.executable,"-I","-B","-c",program,*arguments]

def execute(config):
    # Fixed program, no shell or dynamic provider; stdout is a bounded file.
    command=worker_command(config)
    with TemporaryFile() as output:
        try:
            result=subprocess.run(command,input=encode(config["request"]),stdout=output,
                                  stderr=subprocess.DEVNULL,timeout=config["deadline_ms"]/1000,
                                  env={"PATH":os.defpath,"LANG":"C"},check=False)
        except subprocess.TimeoutExpired:
            return "TIMED_OUT",None
        except OSError:
            return "LAUNCH_FAILED",None
        output.seek(0)
        raw=output.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        return "OUTPUT_LIMIT",None
    if result.returncode:
        return "PROCESS_FAILED",None
    return "SUCCEEDED",raw

def invoke(path,policy_sha256):
    state,reserved=reserve(path,policy_sha256)
    config=reserved["policy"]
    status,raw=execute(config)
    if status=="SUCCEEDED":
        try:
            validate_response(state,config["request"]["role"],config["request"],raw)
            if config["fault_mode"]!="normal":
                raise ValueError("fault fixture cannot succeed")
        except (ValueError,PermissionError):
            status,raw="INVALID_RESPONSE",None
    return finish(path,policy_sha256,reserved["head"],status,raw)

def recover(path,policy_sha256,expected_head):
    # Explicit abandonment fences completion; does not assert worker death.
    return finish(path,policy_sha256,expected_head,"INTERRUPTED")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("checkpoint",type=Path);c.add_argument("database",type=Path)
    c.add_argument("--sha256",required=True);c.add_argument("--role",required=True)
    c.add_argument("--deadline-ms",type=int,default=3000)
    c.add_argument("--fault-mode",choices=MODES,default="normal")
    for action in ("show","invoke","recover"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--policy-sha256",required=True)
        if action=="recover":
            a.add_argument("--head",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.checkpoint,a.database,a.sha256,a.role,a.deadline_ms,a.fault_mode)
    elif a.action=="show":
        result=snapshot(a.database,a.policy_sha256)
    elif a.action=="invoke":
        result=invoke(a.database,a.policy_sha256)
    else:
        result=recover(a.database,a.policy_sha256,a.head)
    print(canonical(result))

if __name__=="__main__":
    main()
