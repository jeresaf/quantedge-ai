"""Local append-only-by-API role audit, with a hash chain. Trusted storage."""
from contextlib import closing
from pathlib import Path
import sqlite3
import json
from .experiment_registry import canonical,digest,now

STEPS=("SCOUT","ARCHITECT","QUANT","SKEPTIC","BUILDER","RISK_GUARDIAN")
TERMINAL=("COMPLETE","FAILED")
class Audit:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS agent_run(id TEXT PRIMARY KEY, task TEXT NOT NULL, started_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS agent_event(run_id TEXT NOT NULL REFERENCES agent_run(id),
              seq INTEGER NOT NULL, stage TEXT NOT NULL, payload TEXT NOT NULL, previous TEXT NOT NULL,
              stamp TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(run_id,seq));
            """)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=30);db.execute("PRAGMA foreign_keys=ON");return db
    def claim(self,task):
        identity=digest(task)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM agent_run WHERE id=?",(identity,)).fetchone():
                raise ValueError("task already claimed; investigate prior run")
            db.execute("INSERT INTO agent_run VALUES (?,?,?)",(identity,canonical(task),now()))
        return identity
    def _verify(self,db,identity):
        row=db.execute("SELECT task FROM agent_run WHERE id=?",(identity,)).fetchone()
        if not row or digest(json.loads(row[0]))!=identity: raise ValueError("task custody mismatch")
        rows=db.execute("SELECT seq,stage,payload,previous,stamp,hash FROM agent_event WHERE run_id=? ORDER BY seq",(identity,)).fetchall()
        chain=[];prev=identity
        for i,(seq,stage,raw,previous,stamp,h) in enumerate(rows,1):
            event={"run_id":identity,"seq":seq,"stage":stage,"payload":json.loads(raw),"previous":previous,"stamp":stamp}
            if seq!=i or previous!=prev or digest(event)!=h: raise ValueError("audit chain mismatch")
            if chain and chain[-1]["stage"] in TERMINAL: raise ValueError("event after terminal")
            expected=STEPS[i-1] if i<=len(STEPS) else "COMPLETE"
            if stage not in (expected,"FAILED"): raise ValueError("invalid stage order")
            chain.append(dict(event,hash=h));prev=h
        return chain
    def append(self,identity,stage,payload):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");chain=self._verify(db,identity)
            if chain and chain[-1]["stage"] in TERMINAL: raise ValueError("run finalized")
            seq=len(chain)+1;expected=STEPS[seq-1] if seq<=len(STEPS) else "COMPLETE"
            if stage not in (expected,"FAILED"): raise ValueError("invalid stage transition")
            prev=chain[-1]["hash"] if chain else identity;stamp=now()
            event={"run_id":identity,"seq":seq,"stage":stage,"payload":payload,"previous":prev,"stamp":stamp}
            h=digest(event)
            db.execute("INSERT INTO agent_event VALUES (?,?,?,?,?,?,?)",(identity,seq,stage,canonical(payload),prev,stamp,h))
            return h
    def inspect(self,identity):
        with closing(self.connect()) as db,db:
            return self._verify(db,identity)
