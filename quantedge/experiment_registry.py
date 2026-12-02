"""Append-only-by-API local experiment registry. Trusted operator storage only."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from datetime import datetime,timezone
import json
import sqlite3

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False,default=str)

def digest(value):
    return sha256(canonical(value).encode()).hexdigest()

def now():
    return datetime.now(timezone.utc).isoformat()

class Registry:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS campaign(
              id TEXT PRIMARY KEY, plan TEXT NOT NULL, budget INTEGER NOT NULL, registered_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS campaign_start(
              campaign_id TEXT PRIMARY KEY REFERENCES campaign(id), started_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attempt(
              campaign_id TEXT NOT NULL REFERENCES campaign(id), seq INTEGER NOT NULL,
              label TEXT NOT NULL, input TEXT NOT NULL, started_at TEXT NOT NULL,
              PRIMARY KEY(campaign_id,seq), UNIQUE(campaign_id,label));
            CREATE TABLE IF NOT EXISTS outcome(
              campaign_id TEXT NOT NULL, seq INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('OK','FAILED')),
              payload TEXT NOT NULL, digest TEXT NOT NULL, ended_at TEXT NOT NULL,
              PRIMARY KEY(campaign_id,seq), FOREIGN KEY(campaign_id,seq) REFERENCES attempt(campaign_id,seq));
            CREATE TABLE IF NOT EXISTS campaign_end(
              campaign_id TEXT PRIMARY KEY REFERENCES campaign(id), status TEXT NOT NULL CHECK(status IN ('COMPLETE','FAILED')),
              payload TEXT NOT NULL, digest TEXT NOT NULL, ended_at TEXT NOT NULL);
            """)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=30)
        db.execute("PRAGMA foreign_keys=ON")
        return db
    def register(self,plan,budget):
        if type(budget) is not int or not 1<=budget<=2000:
            raise ValueError("invalid trial budget")
        spec={"plan":plan,"budget":budget}
        identity=digest(spec)
        with closing(self.connect()) as db,db:
            db.execute("INSERT OR IGNORE INTO campaign VALUES (?,?,?,?)",(identity,canonical(plan),budget,now()))
            if db.execute("SELECT plan,budget FROM campaign WHERE id=?",(identity,)).fetchone()!=(canonical(plan),budget):
                raise ValueError("campaign custody mismatch")
        return identity
    def claim(self,identity):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM campaign WHERE id=?",(identity,)).fetchone():
                raise ValueError("unknown campaign")
            if db.execute("SELECT 1 FROM campaign_start WHERE campaign_id=?",(identity,)).fetchone():
                raise ValueError("campaign already started; no silent reruns")
            db.execute("INSERT INTO campaign_start VALUES (?,?)",(identity,now()))
    def begin(self,identity,label,inputs):
        if not isinstance(label,str) or not label:
            raise ValueError("invalid trial label")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM campaign_start WHERE campaign_id=?",(identity,)).fetchone() or db.execute("SELECT 1 FROM campaign_end WHERE campaign_id=?",(identity,)).fetchone():
                raise ValueError("campaign not active")
            budget=db.execute("SELECT budget FROM campaign WHERE id=?",(identity,)).fetchone()[0]
            count=db.execute("SELECT count(*) FROM attempt WHERE campaign_id=?",(identity,)).fetchone()[0]
            if count>=budget:
                raise ValueError("trial budget exhausted")
            if db.execute("SELECT 1 FROM attempt WHERE campaign_id=? AND label=?",(identity,label)).fetchone():
                raise ValueError("duplicate trial label")
            seq=count+1
            db.execute("INSERT INTO attempt VALUES (?,?,?,?,?)",(identity,seq,label,canonical(inputs),now()))
        return seq
    def finish(self,identity,seq,status,payload):
        if status not in ("OK","FAILED"): raise ValueError("invalid status")
        with closing(self.connect()) as db,db:
            db.execute("INSERT INTO outcome VALUES (?,?,?,?,?,?)",(identity,seq,status,canonical(payload),digest(payload),now()))
    def close(self,identity,status,payload):
        if status not in ("COMPLETE","FAILED"): raise ValueError("invalid status")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM campaign_start WHERE campaign_id=?",(identity,)).fetchone():
                raise ValueError("campaign not started")
            if status=="COMPLETE":
                n,good=db.execute("SELECT count(*),coalesce(sum(CASE WHEN o.status='OK' THEN 1 ELSE 0 END),0) FROM attempt a LEFT JOIN outcome o ON a.campaign_id=o.campaign_id AND a.seq=o.seq WHERE a.campaign_id=?",(identity,)).fetchone()
                if not n or good!=n: raise ValueError("unfinished or failed attempts")
            db.execute("INSERT INTO campaign_end VALUES (?,?,?,?,?)",(identity,status,canonical(payload),digest(payload),now()))
    def inspect(self,identity):
        with closing(self.connect()) as db:
            rows=db.execute("SELECT a.seq,a.label,a.input,o.status,o.payload,o.digest FROM attempt a LEFT JOIN outcome o ON a.campaign_id=o.campaign_id AND a.seq=o.seq WHERE a.campaign_id=? ORDER BY a.seq",(identity,)).fetchall()
            end=db.execute("SELECT status,payload,digest FROM campaign_end WHERE campaign_id=?",(identity,)).fetchone()
        trials=[]
        for seq,label,inputs,status,payload,h in rows:
            item=json.loads(payload) if payload is not None else None
            if payload is not None and digest(item)!=h: raise ValueError("outcome digest mismatch")
            trials.append({"seq":seq,"label":label,"input":json.loads(inputs),"status":status or "STARTED_UNRESOLVED","payload":item})
        if end and digest(json.loads(end[1]))!=end[2]: raise ValueError("campaign digest mismatch")
        return {"trials":trials,"status":end[0] if end else "NOT_FINALIZED","summary":json.loads(end[1]) if end else None}
