"""Offline monetary accounting rehearsal. No credentials, billing service or transport."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import publish_file
from .intelligence_capabilities import exact
from .provider_credentials import policy as credential_policy
from .provider_integration import policy as integration_policy

# Deliberately fabricated prices, not a quotation from any commercial provider.
CURRENCY="USD"
UNIT=1_000_000
INPUT_RATE=2_000_001
OUTPUT_RATE=10_000_001
INPUT_MAX=2000
OUTPUT_MAX=1000
EXTRA_MAX=998
CAP=30000
TASKS=("fixture-a","fixture-b","fixture-c","fixture-d")
SCOPES=("serial","anomaly","uncertain","race","test","other")
MAX_OBSERVED_TOKENS=1_000_000
MAX_OBSERVED_MICROS=1_000_000_000

def integer(value,maximum):
    if type(value) is not int or not 0<=value<=maximum:
        raise ValueError("bounded nonnegative integer required")
    return value

def price(input_tokens,output_tokens,extras):
    a=integer(input_tokens,MAX_OBSERVED_TOKENS)
    b=integer(output_tokens,MAX_OBSERVED_TOKENS)
    e=integer(extras,MAX_OBSERVED_MICROS)
    # Round each separately billable quantity upward; no floating point.
    return (a*INPUT_RATE+UNIT-1)//UNIT+(b*OUTPUT_RATE+UNIT-1)//UNIT+e

def schedule():
    body={"classification":"FABRICATED_PRICE_SCHEDULE_ONLY","currency":CURRENCY,
          "money_unit":"micro_USD","token_rate_denominator":UNIT,
          "input_rate_micros":INPUT_RATE,"output_rate_micros":OUTPUT_RATE,
          "input_token_bound":INPUT_MAX,"billable_output_token_bound":OUTPUT_MAX,
          "all_other_charge_bound_micros":EXTRA_MAX,"rounding":"CEILING_EACH_COMPONENT",
          "model":"fabricated-monetary-fixture-v1","approved":False}
    return dict(body,sha256=digest(body))

def policy(scope="serial"):
    if type(scope) is not str or scope not in SCOPES:
        raise ValueError("unknown fixed fixture scope")
    body={"classification":"OFFLINE_MONETARY_REHEARSAL_POLICY_ONLY",
          "scope":scope,"credential_policy_sha256":credential_policy()["sha256"],
          "integration_policy_sha256":integration_policy()["sha256"],
          "price_schedule":schedule(),"tasks":list(TASKS),
          "fixture_cap_micros":CAP,"per_attempt_bound_micros":price(INPUT_MAX,OUTPUT_MAX,EXTRA_MAX),
          "attempt_limit":2,"automatic_refund":False,"automatic_retry":False,
          "automatic_fallback":False,"actual_currency":None,"actual_spend_ceiling":0,
          "actual_calls_ceiling":0,"approved_provider":None,"approved_model":None,
          "credential_reference":None,"authenticated_identity_verified":False,
          "provider_connected":False,"research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def initial(p):
    return {"head":p["sha256"],"events":[],"active":{},"encumbered_micros":0,
            "observed_invoice_micros":0,"frozen":False}

def reservation(p,s,task):
    if type(task) is not str or task not in TASKS:
        raise ValueError("unknown fixed monetary fixture")
    bound=p["per_attempt_bound_micros"]
    if (s["frozen"] or task in s["active"] or len(s["active"])>=p["attempt_limit"]
            or s["encumbered_micros"]+bound>p["fixture_cap_micros"]):
        raise PermissionError("monetary fixture reservation denied")
    body={"kind":"RESERVATION","seq":len(s["events"])+1,"previous":s["head"],
          "policy_sha256":p["sha256"],"task":task,"reserved_micros":bound,
          "price_schedule_sha256":p["price_schedule"]["sha256"]}
    return dict(body,sha256=digest(body))

def fabricated_invoice(reservation,input_tokens,output_tokens,extras,reported_micros):
    return {"classification":"FABRICATED_INVOICE_ONLY","currency":CURRENCY,
            "reservation_sha256":reservation["sha256"],
            "price_schedule_sha256":reservation["price_schedule_sha256"],
            "input_tokens":input_tokens,"billable_output_tokens":output_tokens,
            "other_charge_micros":extras,"reported_total_micros":reported_micros}

def outcome(p,s,task,reservation_sha256,invoice):
    if type(task) is not str or task not in s["active"]:
        raise PermissionError("unknown reservation")
    entry=s["active"][task]
    r=entry["reservation"]
    if entry["status"]!="STARTED" or type(reservation_sha256) is not str or r["sha256"]!=reservation_sha256:
        raise PermissionError("stale or duplicate outcome")
    measured=None
    recomputed=None
    reasons=[]
    status="UNCERTAIN"
    liability=r["reserved_micros"]
    if invoice is not None:
        keys={"classification","currency","reservation_sha256","price_schedule_sha256",
              "input_tokens","billable_output_tokens","other_charge_micros","reported_total_micros"}
        if type(invoice) is not dict or set(invoice)!=keys:
            raise ValueError("invalid fabricated invoice inventory")
        if (invoice["classification"]!="FABRICATED_INVOICE_ONLY" or invoice["currency"]!=CURRENCY
                or invoice["reservation_sha256"]!=r["sha256"]
                or invoice["price_schedule_sha256"]!=r["price_schedule_sha256"]):
            raise PermissionError("invoice binding denied")
        measured=integer(invoice["reported_total_micros"],MAX_OBSERVED_MICROS)
        recomputed=price(invoice["input_tokens"],invoice["billable_output_tokens"],invoice["other_charge_micros"])
        if invoice["input_tokens"]>INPUT_MAX or invoice["billable_output_tokens"]>OUTPUT_MAX:
            reasons.append("TOKEN_BOUND_EXCEEDED")
        if invoice["other_charge_micros"]>EXTRA_MAX:
            reasons.append("OTHER_CHARGE_BOUND_EXCEEDED")
        if measured!=recomputed:
            reasons.append("INVOICE_MISMATCH")
        if max(measured,recomputed)>r["reserved_micros"]:
            reasons.append("RESERVATION_BOUND_EXCEEDED")
        liability=max(liability,measured,recomputed)
        status="DISCREPANCY" if reasons else "RECONCILED_FIXTURE"
    else:
        reasons.append("UNKNOWN_CHARGE")
    body={"kind":"OUTCOME","seq":len(s["events"])+1,"previous":s["head"],
          "policy_sha256":p["sha256"],"task":task,"reservation_sha256":r["sha256"],
          "invoice":invoice,"observed_invoice_micros":measured,"recomputed_micros":recomputed,
          "liability_micros":liability,"status":status,"reasons":reasons}
    return dict(body,sha256=digest(body))

def apply(s,row):
    task=row["task"]
    if row["kind"]=="RESERVATION":
        s["active"][task]={"reservation":row,"status":"STARTED"}
        s["encumbered_micros"]+=row["reserved_micros"]
    else:
        entry=s["active"][task]
        entry["status"]=row["status"]
        s["encumbered_micros"]+=row["liability_micros"]-entry["reservation"]["reserved_micros"]
        s["observed_invoice_micros"]+=row["observed_invoice_micros"] or 0
        s["frozen"]=s["frozen"] or row["status"]!="RECONCILED_FIXTURE"
    s["events"].append(row)
    s["head"]=row["sha256"]

def read(db,expected_policy_sha256):
    meta=db.execute("SELECT policy FROM monetary_meta LIMIT 2").fetchall()
    if len(meta)!=1 or type(meta[0][0]) is not str or len(meta[0][0])>8192:
        raise ValueError("invalid monetary policy inventory")
    p=policy(json.loads(meta[0][0])["scope"])
    if meta[0][0]!=canonical(p) or p["sha256"]!=expected_policy_sha256:
        raise ValueError("monetary policy mismatch")
    s=initial(p)
    rows=db.execute("SELECT seq,receipt FROM monetary_events ORDER BY seq LIMIT 5").fetchall()
    if len(rows)>4:
        raise ValueError("excess monetary events")
    for seq,raw in rows:
        if seq!=len(s["events"])+1 or type(raw) is not str or len(raw)>8192:
            raise ValueError("invalid monetary event")
        event=json.loads(raw)
        if event["kind"]=="RESERVATION":
            row=reservation(p,s,event["task"])
        elif event["kind"]=="OUTCOME":
            row=outcome(p,s,event["task"],event["reservation_sha256"],event["invoice"])
        else:
            raise ValueError("unknown monetary event")
        if canonical(row)!=raw:
            raise ValueError("monetary receipt mismatch")
        apply(s,row)
    s["remaining_micros"]=max(0,p["fixture_cap_micros"]-s["encumbered_micros"])
    s["over_cap_micros"]=max(0,s["encumbered_micros"]-p["fixture_cap_micros"])
    return p,s

def create(path,scope="serial"):
    p=policy(scope)
    path=Path(path)
    with TemporaryDirectory(dir=path.parent) as tmp:
        target=Path(tmp)/"monetary.db"
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.close(fd)
        with closing(connect(target)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE monetary_meta(policy TEXT NOT NULL)")
            db.execute("CREATE TABLE monetary_events(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL)")
            db.execute("INSERT INTO monetary_meta VALUES(?)",(canonical(p),))
            read(db,p["sha256"])
        publish_file(target,path)
    return p

def snapshot(path,sha):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,sha)[1]

def reserve(path,sha,task):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        p,s=read(db,sha)
        row=reservation(p,s,task)
        db.execute("INSERT INTO monetary_events VALUES(?,?)",(row["seq"],canonical(row)))
        read(db,sha)
        return row

def finish(path,sha,task,reservation_sha256,invoice=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        p,s=read(db,sha)
        row=outcome(p,s,task,reservation_sha256,invoice)
        db.execute("INSERT INTO monetary_events VALUES(?,?)",(row["seq"],canonical(row)))
        read(db,sha)
        return row

def qualification():
    cases=[]
    def deny(name,path,sha,fn,errors):
        prior=snapshot(path,sha)
        try:
            fn()
        except errors:
            if snapshot(path,sha)!=prior:
                raise RuntimeError("denial mutated monetary ledger")
            cases.append({"case":name,"status":"DENIED_NO_MUTATION"})
            return
        raise RuntimeError("expected monetary denial")
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        path=root/"serial.db"
        sha=create(path)["sha256"]
        a=reserve(path,sha,TASKS[0])
        b=reserve(path,sha,TASKS[1])
        deny("duplicate",path,sha,lambda:reserve(path,sha,TASKS[0]),PermissionError)
        deny("exhausted",path,sha,lambda:reserve(path,sha,TASKS[2]),PermissionError)
        inv=fabricated_invoice(a,100,50,0,price(100,50,0))
        deny("cross_task_invoice",path,sha,lambda:finish(path,sha,TASKS[1],b["sha256"],inv),PermissionError)
        deny("wrong_currency",path,sha,lambda:finish(path,sha,TASKS[0],a["sha256"],dict(inv,currency="EUR")),PermissionError)
        deny("wrong_price",path,sha,lambda:finish(path,sha,TASKS[0],a["sha256"],dict(inv,price_schedule_sha256="0"*64)),PermissionError)
        deny("invalid_tokens",path,sha,lambda:finish(path,sha,TASKS[0],a["sha256"],dict(inv,input_tokens=True)),ValueError)
        row=finish(path,sha,TASKS[0],a["sha256"],inv)
        if row["status"]!="RECONCILED_FIXTURE":
            raise RuntimeError("reconciliation failed")
        cases.append({"case":"reconciled","status":row["status"]})
        deny("duplicate_outcome",path,sha,lambda:finish(path,sha,TASKS[0],a["sha256"],inv),PermissionError)
        deny("no_refund",path,sha,lambda:reserve(path,sha,TASKS[3]),PermissionError)
        row=finish(path,sha,TASKS[1],b["sha256"])
        cases.append({"case":"unknown_charge","status":row["status"]})
        serial=snapshot(path,sha)
        if serial["encumbered_micros"]!=CAP or not serial["frozen"]:
            raise RuntimeError("uncertain charge not retained")
        path=root/"anomaly.db"
        sha=create(path,"anomaly")["sha256"]
        a=reserve(path,sha,TASKS[0])
        inv=fabricated_invoice(a,2001,1000,1000,40000)
        row=finish(path,sha,TASKS[0],a["sha256"],inv)
        anomaly=snapshot(path,sha)
        if row["status"]!="DISCREPANCY" or not anomaly["frozen"] or anomaly["over_cap_micros"]!=10000:
            raise RuntimeError("discrepancy not retained")
        cases.append({"case":"over_cap_discrepancy","status":row["status"]})
        deny("frozen_after_discrepancy",path,sha,lambda:reserve(path,sha,TASKS[1]),PermissionError)
        path=root/"unknown.db"
        sha=create(path,"uncertain")["sha256"]
        a=reserve(path,sha,TASKS[0])
        finish(path,sha,TASKS[0],a["sha256"])
        deny("frozen_with_remaining_budget",path,sha,lambda:reserve(path,sha,TASKS[1]),PermissionError)
        path=root/"race.db"
        sha=create(path,"race")["sha256"]
        barrier=Barrier(4)
        def contender(task):
            barrier.wait(timeout=10)
            try:
                reserve(path,sha,task)
                return True
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(contender,TASKS))
        final=snapshot(path,sha)
        if sum(results)!=2 or final["encumbered_micros"]!=CAP or len(final["events"])!=2:
            raise RuntimeError("monetary race mismatch")
    body={"classification":"MONETARY_FIXTURE_QUALIFICATION_ONLY","policy_sha256":policy()["sha256"],
          "cases":cases,"fixture_cap_micros":CAP,"per_attempt_bound_micros":policy()["per_attempt_bound_micros"],
          "serial_encumbered_micros":serial["encumbered_micros"],
          "serial_observed_invoice_micros":serial["observed_invoice_micros"],
          "discrepancy_encumbered_micros":anomaly["encumbered_micros"],
          "discrepancy_over_cap_micros":anomaly["over_cap_micros"],
          "race":{"contenders":4,"winners":2,"denied":2},
          "status":"PASS_OFFLINE_MONETARY_FIXTURES_ONLY","actual_api_spend":0,
          "model_calls":0,"economic_evaluations":0,"real_orders":0,"credential_loaded":False,
          "provider_connected":False,"research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else policy()))

if __name__=="__main__":
    main()
