"""One-shot integrated offline provider fixtures on a shared disposable ledger."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import http.client
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import publish_file
from .intelligence_invocations import execute,MODES,FAILURES
from .intelligence_providers import encode,MAX_BYTES
from .provider_adapter import configuration,validate_configuration
from .provider_credentials import policy as credential_policy
from .provider_response import policy as response_policy,review
from .provider_readiness import state,rejects
from . import provider_expenditure as budget

FAILURE_STATUSES=tuple(FAILURES)

def policy(mode="normal",*,managed=False,network=False):
    if type(mode) is not str or mode not in MODES:
        raise ValueError("unknown fixed worker mode")
    c=configuration()
    body={"classification":"INTEGRATED_OFFLINE_PROVIDER_POLICY_ONLY",
          "configuration_sha256":c["sha256"],
          "credential_policy_sha256":credential_policy()["sha256"],
          "expenditure_policy_sha256":budget.policy()["sha256"],
          "response_policy_sha256":response_policy()["sha256"],
          "fault_mode":mode,"deadline_ms":200 if mode=="timeout" else 3000,
          "actual_calls_ceiling":0,"actual_spend_ceiling":0,
          "automatic_retry":False,"automatic_fallback":False,
          "provider_connected":False,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    if type(managed) is not bool or type(network) is not bool or (network and not managed):
        raise ValueError("invalid managed policy flag")
    if network and mode!="normal":raise ValueError("C17 requires the exact normal offline policy")
    if managed:body["authority_dispatch"]="C17_REQUIRED" if network else "C15_REQUIRED"
    return dict(body,sha256=digest(body))

def context(task):
    req=budget.request(task)
    scenario,role=budget.TASKS[task]
    return state(scenario),role,req

def response_review(task,raw):
    s,role,req=context(task)
    c=configuration()
    return review(encode(c),c["sha256"],s,role,encode(req),raw)

def evidence(p,outcome,worker_status,raw):
    task=outcome["task"]
    receipt=None
    if worker_status=="SUCCEEDED":
        if p["fault_mode"]!="normal" or type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES:
            raise ValueError("invalid successful fixture evidence")
        receipt=response_review(task,raw)
        if (receipt["status"]!="ACCEPT_FIXTURE_PRODUCT"
                or outcome["status"]!="RECONCILED_FIXTURE"
                or outcome["fabricated_response_bytes"]!=len(raw)):
            raise ValueError("response evidence does not reconcile")
    elif (type(worker_status) is not str or worker_status not in FAILURE_STATUSES
          or raw is not None or outcome["status"]!="UNCERTAIN_CHARGE"):
        raise ValueError("invalid uncertain fixture evidence")
    body={"classification":"INTEGRATED_FIXTURE_OUTCOME_ONLY",
          "policy_sha256":p["sha256"],"task":task,
          "reservation_sha256":outcome["reservation_sha256"],
          "outcome_sha256":outcome["sha256"],"worker_status":worker_status,
          "response_review":receipt,"status":outcome["status"],
          "workflow_advanced":False,"credential_loaded":False,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,"release_authorized":False}
    return dict(body,sha256=digest(body))

def read(db,expected_policy_sha256):
    meta=db.execute("SELECT policy FROM integration_meta LIMIT 2").fetchall()
    if len(meta)!=1 or type(meta[0][0]) is not str or len(meta[0][0])>8192:
        raise ValueError("invalid integration metadata")
    stored=json.loads(meta[0][0])
    dispatch_mode=stored.get("authority_dispatch")
    p=policy(stored["fault_mode"],managed=dispatch_mode in ("C15_REQUIRED","C17_REQUIRED"),
             network=dispatch_mode=="C17_REQUIRED")
    if meta[0][0]!=canonical(p) or p["sha256"]!=expected_policy_sha256:
        raise ValueError("integration policy mismatch")
    s=budget.read(db)
    outcomes={x["seq"]:x for x in s["events"] if x["kind"]=="OUTCOME"}
    rows=db.execute("SELECT seq,receipt,response FROM integration_evidence ORDER BY seq LIMIT 3").fetchall()
    if len(rows)!=len(outcomes) or {x[0] for x in rows}!=set(outcomes):
        raise ValueError("integration evidence inventory mismatch")
    accepted=[]
    for seq,raw,blob in rows:
        if type(raw) is not str or len(raw)>16384:
            raise ValueError("invalid integration evidence")
        item=json.loads(raw)
        expected=evidence(p,outcomes[seq],item["worker_status"],blob)
        if raw!=canonical(expected):
            raise ValueError("integration evidence mismatch")
        accepted.append(expected)
    scope=managed_meta(db)
    expected_dispatch=None if scope is None else ("C17_REQUIRED" if scope["classification"]==NETWORK_SCOPE else "C15_REQUIRED")
    if expected_dispatch!=p.get("authority_dispatch"):
        raise ValueError("managed policy and ledger metadata disagree")
    if scope is not None:
        reservations={x["seq"]:x for x in s["events"] if x["kind"]=="RESERVATION"}
        dispatch=db.execute("SELECT seq,event FROM managed_dispatch ORDER BY seq LIMIT 3").fetchall()
        if len(dispatch)!=len(reservations) or {x[0] for x in dispatch}!=set(reservations):
            raise ValueError("managed dispatch inventory mismatch")
        for seq,raw in dispatch:
            if type(raw) is not str or len(raw)>8192:raise ValueError("managed dispatch size")
            event=json.loads(raw)
            if canonical(event)!=raw:raise ValueError("managed dispatch encoding")
            validate_managed_record(scope,p,reservations[seq],event)
    return p,s,accepted

LOOPBACK_SCOPE="C15_MANAGED_OFFLINE_PROVIDER_ONLY"
NETWORK_SCOPE="C17_MANAGED_NETWORK_OFFLINE_PROVIDER_ONLY"

def network_scope(c,f,t,role):
    from deployment import phase21c13_authority as a
    if role not in ("source","destination"):
        raise PermissionError("managed fixture application role required")
    return {"classification":NETWORK_SCOPE,"run":c["run"],"config_pin":a.digest(c),
            "floor_binding_pin":a.digest(f),"network_pin":a.digest(t),
            "network_scope":t["scope"],"role":role}

def managed_materials(root,role,*,network_pin=None,attest=None):
    from deployment import phase21c13_authority as a
    if role not in ("source","destination"):
        raise PermissionError("managed fixture application role required")
    try:
        if network_pin is None:
            if attest is not None:raise PermissionError("owner attestation requires network binding")
            from deployment import phase21c15_floor as floor
            pub,c,_,f=floor.materials(Path(root))
            return pub,c,{"classification":LOOPBACK_SCOPE,"run":c["run"],
                         "config_pin":a.digest(c),"floor_binding_pin":a.digest(f),"role":role}
        from deployment import phase21c16_network as net
        pub,c,_,f,t=net.materials(Path(root),network_pin)
        # Applies both to ledger creation and every authority-committed dispatch;
        # actual owner VM checks are not replaced by hosted namespace checks.
        net.preflight(c,t,role,attest)
        return pub,c,network_scope(c,f,t,role)
    except (ValueError,KeyError,TypeError,OSError) as exc:
        raise PermissionError("managed material or execution identity denied") from None

def managed_scope(root,role,*,network_pin=None,attest=None):
    return managed_materials(root,role,network_pin=network_pin,attest=attest)[2]

def managed_request(scope,policy_sha256,task,epoch,version):
    from deployment import phase21c13_authority as a
    from deployment import phase21b_boundary as b
    from deployment.phase21c15_floor import MANAGED_PREFIX
    # The globally stable marker is consumed only by an actual committed write.
    # Role-scoped nonces keep denied requests from poisoning another role.
    identity={"run":scope["run"],"config_pin":scope["config_pin"],
              "floor_binding_pin":scope["floor_binding_pin"],"policy":policy_sha256,"task":task}
    if scope["classification"]==NETWORK_SCOPE:identity["network_pin"]=scope["network_pin"]
    intent=b.sha(b.canonical(identity))
    nonce=MANAGED_PREFIX+b.sha(b.canonical({"marker":intent,"role":scope["role"]}))[:28]
    return a.request_shape({"nonce":nonce,"action":"write","epoch":epoch,"version":version,
                            "value":"fabricated-"+intent[:32]})

def managed_meta(db):
    exists=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='managed_authority'").fetchall()
    if not exists:
        if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='managed_dispatch'").fetchall():
            raise ValueError("orphan managed dispatch ledger")
        return None
    rows=db.execute("SELECT scope FROM managed_authority LIMIT 2").fetchall()
    if len(rows)!=1 or type(rows[0][0]) is not str or len(rows[0][0])>2048:
        raise ValueError("invalid managed scope")
    scope=json.loads(rows[0][0])
    from deployment import phase21c13_authority as a
    keys=("classification","run","config_pin","floor_binding_pin","role")
    if scope.get("classification")==NETWORK_SCOPE:
        a.exact(scope,(*keys,"network_pin","network_scope"))
        if not a.pin(scope["network_pin"]) or scope["network_scope"] not in ("HOSTED_NETNS","OWNER_VM"):
            raise ValueError("invalid managed network scope")
    else:a.exact(scope,keys)
    if (rows[0][0]!=canonical(scope) or scope["classification"] not in (LOOPBACK_SCOPE,NETWORK_SCOPE)
            or not a.nonce(scope["run"]) or not a.pin(scope["config_pin"]) or not a.pin(scope["floor_binding_pin"])
            or scope["role"] not in ("source","destination")):
        raise ValueError("invalid managed scope")
    return scope

def validate_managed_record(scope,p,reservation,record):
    from deployment import phase21c13_authority as a
    from deployment import phase21b_boundary as b
    if type(record) is not dict or record.get("result")!="COMMITTED" or record.get("role")!=scope["role"]:
        raise PermissionError("managed dispatch not committed")
    req=record["request"]
    expected=managed_request(scope,p["sha256"],reservation["task"],req["epoch"],req["version"])
    if (a.public_request(expected)!=req or record["version"]!=req["version"]+1
            or record["epoch"]!=req["epoch"] or record["value_hash"]!=req["value_hash"]
            or record["sha256"]!=b.sha(b.canonical({k:v for k,v in record.items() if k!="sha256"}))):
        raise ValueError("managed receipt mismatch")

def managed_dispatch(db,p,row,scope,root,role,epoch,version,network_pin=None,attest=None):
    from deployment import phase21c13_authority as a
    pub,c,actual=managed_materials(root,role,network_pin=network_pin,attest=attest)
    if actual!=scope:
        raise PermissionError("managed scope mismatch")
    req=managed_request(scope,p["sha256"],row["task"],epoch,version)
    try:
        out=a.request(c,role,pub/"front-ca.pem",Path(root)/role/"leaf.pem",Path(root)/role/"key.pem",req,timeout=12)
    except (OSError,ValueError,http.client.HTTPException):
        raise PermissionError("managed authority unavailable; no fallback") from None
    if out["status"]!=200 or out["response"]["record"]["result"]!="COMMITTED":
        raise PermissionError("managed authority denied; no fallback")
    event=out["response"]["record"];validate_managed_record(scope,p,row,event)
    db.execute("INSERT INTO managed_dispatch VALUES(?,?)",(row["seq"],canonical(event)))

def create(path,mode="normal",*,managed=None):
    p=policy(mode,managed=managed is not None,network=isinstance(managed,dict) and managed.get("classification")==NETWORK_SCOPE)
    path=Path(path)
    with TemporaryDirectory(dir=path.parent) as tmp:
        dbpath=Path(tmp)/"integration.db"
        budget.create(dbpath)
        with closing(connect(dbpath)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE integration_meta(policy TEXT NOT NULL)")
            db.execute("CREATE TABLE integration_evidence(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL,response BLOB)")
            db.execute("INSERT INTO integration_meta VALUES(?)",(canonical(p),))
            if managed is not None:
                db.execute("CREATE TABLE managed_authority(scope TEXT NOT NULL)")
                db.execute("CREATE TABLE managed_dispatch(seq INTEGER PRIMARY KEY,event TEXT NOT NULL)")
                db.execute("INSERT INTO managed_authority VALUES(?)",(canonical(managed),))
                managed_meta(db)
            read(db,p["sha256"])
        publish_file(dbpath,path)
    return p

def snapshot(path,expected_policy_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        p,s,rows=read(db,expected_policy_sha256)
        return {"policy":p,"ledger":s,"evidence":rows}

def reserve(path,expected_policy_sha256,config_raw,config_sha256,task,*,managed=None):
    # The only allowed configuration has no credential or endpoint.
    c=validate_configuration(config_raw,config_sha256)
    if c["credential_reference"] is not None or c["endpoint"] is not None:
        raise PermissionError("offline configuration required")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        p,s,_=read(db,expected_policy_sha256)
        if p["configuration_sha256"]!=c["sha256"]:
            raise PermissionError("configuration does not match integration policy")
        row=budget.reservation(task,len(s["events"])+1,s["head"],s["charged"],s["active"])
        scope=managed_meta(db)
        if scope is None and managed is not None:raise PermissionError("managed ledger required")
        if scope is not None:
            if managed is None:raise PermissionError("managed ledger requires online authority")
            if len(managed) not in (4,6):raise PermissionError("managed dispatch arguments")
            managed_dispatch(db,p,row,scope,*managed)
        db.execute("INSERT INTO events VALUES(?,?)",(row["seq"],canonical(row)))
        read(db,expected_policy_sha256)
        return p,row

def finish(path,expected_policy_sha256,task,reservation_sha256,worker_status,raw=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        p,s,_=read(db,expected_policy_sha256)
        successful=worker_status=="SUCCEEDED"
        row=budget.terminal(task,len(s["events"])+1,s["head"],s["active"],reservation_sha256,
                            "RECONCILED_FIXTURE" if successful else "UNCERTAIN_CHARGE",
                            len(raw) if successful and type(raw) is bytes else None)
        receipt=evidence(p,row,worker_status,raw)
        db.execute("INSERT INTO events VALUES(?,?)",(row["seq"],canonical(row)))
        db.execute("INSERT INTO integration_evidence VALUES(?,?,?)",(row["seq"],canonical(receipt),raw))
        read(db,expected_policy_sha256)
        return receipt

def invoke(path,expected_policy_sha256,config_raw,config_sha256,task):
    return _invoke(path,expected_policy_sha256,config_raw,config_sha256,task)

def invoke_managed(path,expected_policy_sha256,config_raw,config_sha256,task,*,root,role,epoch,version,network_pin=None,attest=None):
    """Single authority-committed dispatch of an existing offline provider task.

    A transport ambiguity is deliberately not retried. Native commit is not a
    promise of subsequent worker completion; the existing ledger owns outcome.
    """
    return _invoke(path,expected_policy_sha256,config_raw,config_sha256,task,managed=(root,role,epoch,version,network_pin,attest))

def _invoke(path,expected_policy_sha256,config_raw,config_sha256,task,*,managed=None):
    p,row=reserve(path,expected_policy_sha256,config_raw,config_sha256,task,managed=managed)
    req=budget.request(task)
    if row["request_sha256"]!=req["sha256"]:
        raise RuntimeError("reserved request mismatch")
    status,raw=execute({"request":req,"fault_mode":p["fault_mode"],"deadline_ms":p["deadline_ms"]})
    if status=="SUCCEEDED":
        reviewed=response_review(task,raw)
        if reviewed["status"]!="ACCEPT_FIXTURE_PRODUCT" or p["fault_mode"]!="normal":
            status,raw="INVALID_RESPONSE",None
    else:
        raw=None
    return finish(path,expected_policy_sha256,task,row["sha256"],status,raw)

def recover(path,expected_policy_sha256,task,reservation_sha256):
    """Operator fixture recovery after quiescence; never resumes or reruns a worker."""
    return finish(path,expected_policy_sha256,task,reservation_sha256,"INTERRUPTED")

def qualification():
    c=configuration()
    cfg=encode(c)
    cases=[]
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        path=root/"nominal.db"
        p=create(path)
        sha=p["sha256"]
        def call(task):
            return invoke(path,sha,cfg,c["sha256"],task)
        for task in (0,1):
            result=call(task)
            if result["status"]!="RECONCILED_FIXTURE":
                raise RuntimeError("normal fixture not reconciled")
            cases.append({"case":"normal_"+str(task),"result":result})
        s=snapshot(path,sha)
        if s["evidence"][1]["response_review"]["route_status"]!="FIXTURE_VETO":
            raise RuntimeError("data gap veto lost")
        for label,fn,errors in (
            ("duplicate",lambda:call(0),PermissionError),
            ("budget_exhausted",lambda:call(2),PermissionError),
            ("invalid_config",lambda:invoke(path,sha,cfg,"0"*64,3),PermissionError)):
            rejects(fn,errors)
            if snapshot(path,sha)!=s:
                raise RuntimeError("denied invocation changed ledger")
            cases.append({"case":label,"status":"DENY_NO_MUTATION"})
        for mode,expected in (("invalid","INVALID_RESPONSE"),("timeout","TIMED_OUT"),
                              ("failure","PROCESS_FAILED"),("oversized","OUTPUT_LIMIT")):
            path=root/(mode+".db")
            p=create(path,mode)
            result=invoke(path,p["sha256"],cfg,c["sha256"],0)
            if result["worker_status"]!=expected or result["status"]!="UNCERTAIN_CHARGE":
                raise RuntimeError("fixture failure mismatch: "+mode)
            if snapshot(path,p["sha256"])["ledger"]["charged"]["attempts"]!=1:
                raise RuntimeError("failed reservation lost")
            cases.append({"case":mode,"result":result})
        path=root/"interruption.db"
        p=create(path)
        sha=p["sha256"]
        _,row=reserve(path,sha,cfg,c["sha256"],0)
        rejects(lambda:invoke(path,sha,cfg,c["sha256"],0),PermissionError)
        result=recover(path,sha,0,row["sha256"])
        if result["worker_status"]!="INTERRUPTED":
            raise RuntimeError("recovery mismatch")
        before=snapshot(path,sha)
        rejects(lambda:recover(path,sha,0,row["sha256"]),PermissionError)
        if snapshot(path,sha)!=before:
            raise RuntimeError("late recovery changed ledger")
        cases.append({"case":"interruption","result":result})
        path=root/"race.db"
        p=create(path)
        sha=p["sha256"]
        barrier=Barrier(4)
        def contender(task):
            barrier.wait(timeout=10)
            try:
                result=invoke(path,sha,cfg,c["sha256"],task)
                if result["status"]!="RECONCILED_FIXTURE":
                    raise RuntimeError("race worker failure")
                return True
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes=list(pool.map(contender,range(4)))
        final=snapshot(path,sha)
        if sum(outcomes)!=2 or final["ledger"]["charged"]["attempts"]!=2 or len(final["evidence"])!=2:
            raise RuntimeError("integrated race mismatch")
    body={"classification":"INTEGRATED_PROVIDER_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"cases":cases,
          "serial_successes":2,"serial_denials":3,"serial_uncertain":5,
          "race":{"contenders":4,"winners":2,"denied":2},
          "status":"PASS_INTEGRATED_PROVIDER_FIXTURES_ONLY",
          "provider_connected":False,"credential_loaded":False,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,"release_authorized":False,
          "promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else policy()))

if __name__=="__main__":
    main()
