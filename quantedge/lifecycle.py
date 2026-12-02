"""Research-only strategy lifecycle. No deployment or approval transitions."""
from contextlib import closing
from pathlib import Path
from dataclasses import asdict
import sqlite3
import json
import re
from .research_lab import Hypothesis
from .experiment_registry import canonical,digest,now

TRANSITIONS={"REGISTERED":("SUSPENDED","RETIRED"),"SUSPENDED":("REGISTERED","RETIRED"),"RETIRED":()}
MAX_VERSIONS=2000
MAX_EVENTS=1000

class Strategies:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        if self.path.is_symlink(): raise ValueError("unsafe registry")
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS strategy_version(id TEXT PRIMARY KEY, name TEXT NOT NULL, spec TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS strategy_event(version_id TEXT NOT NULL REFERENCES strategy_version(id),
                seq INTEGER NOT NULL, payload TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(version_id,seq));
            """)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=30);db.execute("PRAGMA foreign_keys=ON");return db
    def register(self,name,hypothesis,campaign_id,registry):
        if not isinstance(name,str) or not re.fullmatch("[a-zA-Z0-9_-]{1,64}",name) or not isinstance(hypothesis,Hypothesis):
            raise ValueError("invalid strategy")
        if not isinstance(campaign_id,str) or not re.fullmatch("[0-9a-f]{64}",campaign_id):
            raise ValueError("invalid campaign ID")
        saved=registry.inspect(campaign_id)
        if saved["status"]!="COMPLETE" or saved["summary"]["promotion"]!="BLOCKED" or not saved["trials"] or any(t["status"]!="OK" for t in saved["trials"]):
            raise ValueError("complete exploratory evidence required")
        h=json.loads(canonical(asdict(hypothesis)))
        if not any(t["input"].get("hypothesis")==h and t["label"].endswith(":test") for t in saved["trials"]):
            raise ValueError("strategy lacks recorded evaluation")
        spec={"schema":1,"name":name,"hypothesis":h,"campaign_id":campaign_id,
              "campaign_summary_sha256":digest(saved["summary"]),"classification":"EXPLORATORY_ONLY","promotion":"BLOCKED"}
        identity=digest(spec)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute("SELECT spec FROM strategy_version WHERE id=?",(identity,)).fetchone()
            if existing:
                if existing!=(canonical(spec),): raise ValueError("strategy custody mismatch")
                self._read(db,identity)
                return identity
            if db.execute("SELECT count(*) FROM strategy_version").fetchone()[0]>=MAX_VERSIONS:
                raise ValueError("version ceiling reached")
            db.execute("INSERT INTO strategy_version VALUES (?,?,?)",(identity,name,canonical(spec)))
            self._append(db,identity,1,identity,"REGISTERED","Exploratory evidence registered")
        return identity
    def _append(self,db,identity,seq,previous,state,reason):
        payload={"version_id":identity,"seq":seq,"previous":previous,"state":state,"reason":reason,"at":now()}
        h=digest(payload)
        db.execute("INSERT INTO strategy_event VALUES (?,?,?,?)",(identity,seq,canonical(payload),h))
    def _read(self,db,identity):
        row=db.execute("SELECT name,spec FROM strategy_version WHERE id=?",(identity,)).fetchone()
        if not row: raise ValueError("unknown strategy")
        spec=json.loads(row[1])
        if digest(spec)!=identity or spec["name"]!=row[0] or spec["promotion"]!="BLOCKED":
            raise ValueError("strategy spec custody mismatch")
        rows=db.execute("SELECT seq,payload,hash FROM strategy_event WHERE version_id=? ORDER BY seq LIMIT ?",(identity,MAX_EVENTS+1)).fetchall()
        if not rows or len(rows)>MAX_EVENTS: raise ValueError("invalid lifecycle length")
        prev=identity;state=None;events=[]
        for i,(seq,raw,h) in enumerate(rows,1):
            e=json.loads(raw)
            if seq!=i or e["seq"]!=i or e["version_id"]!=identity or e["previous"]!=prev or digest(e)!=h:
                raise ValueError("strategy event custody mismatch")
            if e["state"] not in (("REGISTERED",) if state is None else TRANSITIONS[state]):
                raise ValueError("invalid lifecycle sequence")
            state=e["state"];prev=h;events.append(dict(e,hash=h))
        return {"version_id":identity,"spec":spec,"state":state,"head":prev,"events":events,"promotion":"BLOCKED"}
    def inspect(self,identity):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN")
            return self._read(db,identity)
    def transition(self,identity,state,reason,*,expected_head):
        if not isinstance(reason,str) or not 1<=len(reason.strip())<=500: raise ValueError("reason required")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            item=self._read(db,identity)
            if expected_head!=item["head"]: raise ValueError("strategy head conflict")
            if state not in TRANSITIONS[item["state"]]: raise PermissionError("research transition denied")
            if len(item["events"])>=MAX_EVENTS: raise ValueError("event ceiling reached")
            self._append(db,identity,len(item["events"])+1,item["head"],state,reason)
            return self._read(db,identity)
