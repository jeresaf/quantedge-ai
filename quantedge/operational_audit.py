"""Bounded persistent redacted audit for the private fixture dashboard.

Local hash chaining detects inconsistency, not privileged rewrite or rollback.
No credentials, arbitrary paths, request content or actual trading data.
"""
from contextlib import closing
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from .experiment_registry import canonical,digest

CLASS="PHASE18_PRIVATE_OPERATIONAL_AUDIT_ONLY"
MAX_EVENTS=2048
METHODS=("GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","CONNECT","TRACE","OTHER","TRANSPORT")
ROUTES=("/","/intelligence","/research","/portfolio","/operations","/administration","/style.css",
        "/healthz","/readyz","/metrics","UNRECOGNIZED","TLS")
ROLES=("viewer","auditor","administrator","UNAUTHENTICATED")
STATUSES=(0,200,400,401,403,404,405,408,414,429,431,500,501,503,505)

def require(ok,message):
    if not ok:raise ValueError(message)

def identity(paper_pin,research_pin,client_pin):
    for pin in (paper_pin,research_pin,client_pin):
        require(type(pin) is str and re.fullmatch("[0-9a-f]{64}",pin),"exact audit identity pin required")
    return {"classification":CLASS,"schema":1,"paper_pin":paper_pin,"research_pin":research_pin,
            "client_pin":client_pin,"capacity":MAX_EVENTS}

def normalize(method,path,role,status):
    require(type(status) is int and 0<=status<=599,"invalid status")
    if status==0:
        require(method=="TRANSPORT" and path=="TLS" and role is None,"invalid transport outcome")
        return {"method":"TRANSPORT","route":"TLS","role":"UNAUTHENTICATED","status":0}
    return {"method":method if method in METHODS[:-1] else "OTHER",
            "route":path if path in ROUTES[:-2] else "UNRECOGNIZED",
            "role":role if role in ROLES[:-1] else "UNAUTHENTICATED","status":status}

def receipt(seq,previous,event):
    body={"sequence":seq,"previous":previous,**event}
    return dict(body,sha256=digest(body))

def storage(path):
    path=Path(path)
    st=path.lstat();parent=path.parent.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600
            and stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid()
            and stat.S_IMODE(parent.st_mode)==0o700 and st.st_size<=8*1024*1024,
            "private bounded audit storage required")
    return path

def connect(path,write=False):
    path=storage(path)
    return sqlite3.connect(path.resolve().as_uri()+("?mode=rw" if write else "?mode=ro"),uri=True,timeout=3)

def create(path,config):
    require(config==identity(config["paper_pin"],config["research_pin"],config["client_pin"]),"audit identity mismatch")
    path=Path(path)
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    with closing(connect(path,True)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1),record TEXT NOT NULL)")
        db.execute("CREATE TABLE event(seq INTEGER PRIMARY KEY,record TEXT NOT NULL)")
        db.execute("INSERT INTO policy VALUES(1,?)",(canonical(config),))
    return snapshot(path,config)

def read(db,config):
    require(config==identity(config["paper_pin"],config["research_pin"],config["client_pin"]),"audit identity mismatch")
    require(db.execute("SELECT id,record FROM policy LIMIT 2").fetchall()==[(1,canonical(config))],
            "audit policy mismatch")
    rows=db.execute("SELECT seq,record FROM event ORDER BY seq LIMIT ?",(MAX_EVENTS+1,)).fetchall()
    require(len(rows)<=MAX_EVENTS,"audit capacity exceeded")
    events=[];head=digest(config)
    for i,(seq,raw) in enumerate(rows,1):
        require(type(raw) is str and len(raw)<=1024,"invalid audit row size")
        r=json.loads(raw)
        ev=normalize(r["method"],r["route"],None if r["role"]=="UNAUTHENTICATED" else r["role"],r["status"])
        require(seq==i and raw==canonical(receipt(i,head,ev)),"audit chain mismatch")
        events.append(r);head=r["sha256"]
    return events,head

def snapshot(path,config):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN");events,head=read(db,config)
    counts={}
    for r in events:counts[str(r["status"])]=counts.get(str(r["status"]),0)+1
    alerts=[]
    if counts.get("0",0)>=2:alerts.append("TLS_DENIALS")
    if sum(counts.get(k,0) for k in ("401","403","429"))>=2:alerts.append("ACCESS_DENIALS")
    if counts.get("405",0):alerts.append("WRITE_DENIED")
    if any(int(k)>=500 for k in counts):alerts.append("SERVER_ERRORS")
    if len(events)>=MAX_EVENTS*9//10:alerts.append("AUDIT_CAPACITY_NEAR")
    return {"classification":CLASS,"head":head,"total":len(events),"capacity":MAX_EVENTS,
            "counts":counts,"alerts":alerts,"events":events}

def append(path,config,method,route,role,status):
    event=normalize(method,route,role,status)
    with closing(connect(path,True)) as db,db:
        db.execute("BEGIN IMMEDIATE");rows,head=read(db,config)
        require(len(rows)<MAX_EVENTS,"audit capacity exhausted")
        r=receipt(len(rows)+1,head,event)
        db.execute("INSERT INTO event VALUES(?,?)",(r["sequence"],canonical(r)))
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("database",type=Path)
    for k in ("paper-pin","research-pin","client-pin"):p.add_argument("--"+k,required=True)
    a=p.parse_args()
    print(canonical(snapshot(a.database,identity(a.paper_pin,a.research_pin,a.client_pin))))

if __name__=="__main__":main()
