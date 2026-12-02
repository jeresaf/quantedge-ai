"""Append-only-by-API local experiment registry. Trusted operator storage only."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from datetime import date,datetime,timezone
import json
import sqlite3

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False,default=str)

def digest(value):
    return sha256(canonical(value).encode()).hexdigest()

def now():
    return datetime.now(timezone.utc).isoformat()

class Registry:
    def __init__(self,path,*,total_budget=2000):
        if type(total_budget) is not int or not 1<=total_budget<=100000:
            raise ValueError("invalid registry lifetime budget")
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS budget_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1), ceiling INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS campaign(
              id TEXT PRIMARY KEY, plan TEXT NOT NULL, budget INTEGER NOT NULL, registered_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS reservation(
              campaign_id TEXT PRIMARY KEY REFERENCES campaign(id), symbol TEXT NOT NULL,
              dev_start TEXT NOT NULL, dev_end TEXT NOT NULL, hold_start TEXT NOT NULL, hold_end TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS joint_reservation(
              campaign_id TEXT NOT NULL REFERENCES campaign(id), symbol TEXT NOT NULL,
              dev_start TEXT NOT NULL, dev_end TEXT NOT NULL, hold_start TEXT NOT NULL, hold_end TEXT NOT NULL,
              PRIMARY KEY(campaign_id,symbol));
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
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO budget_policy VALUES (1,?)",(total_budget,))
            if db.execute("SELECT ceiling FROM budget_policy WHERE singleton=1").fetchone()!=(total_budget,):
                raise ValueError("registry budget cannot be silently changed")
            if db.execute("SELECT count(*) FROM attempt").fetchone()[0]>total_budget:
                raise ValueError("existing attempts exceed budget")
    def connect(self):
        db=sqlite3.connect(self.path,timeout=30)
        db.execute("PRAGMA foreign_keys=ON")
        return db
    def require_admission(self):
        from .admission import require_open
        require_open()
    def register(self,plan,budget,*,scope=None,scopes=None):
        self.require_admission()
        if type(budget) is not int or not 1<=budget<=2000:
            raise ValueError("invalid trial budget")
        spec={"plan":plan,"budget":budget}
        def normalize(scope):
            if (not isinstance(scope,tuple) or len(scope)!=5 or scope[0] not in ("BTCUSDT","ETHUSDT")
                or any(type(x) is not date for x in scope[1:]) or not scope[1]<=scope[2]<scope[3]<=scope[4]):
                raise ValueError("invalid holdout reservation")
            return (scope[0],*(d.isoformat() for d in scope[1:]))
        if scope is not None and scopes is not None: raise ValueError("choose single or joint reservation")
        if scope is not None:
            scope=normalize(scope);spec["reservation"]=scope
        if scopes is not None:
            if not isinstance(scopes,tuple) or len(scopes)!=2: raise ValueError("two-market reservation required")
            scopes=tuple(sorted(normalize(s) for s in scopes))
            if tuple(s[0] for s in scopes)!=("BTCUSDT","ETHUSDT"): raise ValueError("distinct markets required")
            spec["joint_reservations"]=scopes
        identity=digest(spec)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            for reservation in (scopes if scopes is not None else (scope,) if scope is not None else ()):
                symbol,ds,de,hs,he=reservation
                for old_id,ods,ode,ohs,ohe in db.execute("SELECT campaign_id,dev_start,dev_end,hold_start,hold_end FROM reservation WHERE symbol=? UNION ALL SELECT campaign_id,dev_start,dev_end,hold_start,hold_end FROM joint_reservation WHERE symbol=?",(symbol,symbol)):
                    if old_id==identity: continue
                    if ds<=ohe and ohs<=de or hs<=ode and ods<=he or hs<=ohe and ohs<=he:
                        raise ValueError("holdout reservation conflict")
            db.execute("INSERT OR IGNORE INTO campaign VALUES (?,?,?,?)",(identity,canonical(plan),budget,now()))
            if db.execute("SELECT plan,budget FROM campaign WHERE id=?",(identity,)).fetchone()!=(canonical(plan),budget):
                raise ValueError("campaign custody mismatch")
            if scope is not None:
                db.execute("INSERT OR IGNORE INTO reservation VALUES (?,?,?,?,?,?)",(identity,*scope))
                if db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM reservation WHERE campaign_id=?",(identity,)).fetchone()!=scope:
                    raise ValueError("reservation custody mismatch")
            if scopes is not None:
                db.executemany("INSERT OR IGNORE INTO joint_reservation VALUES (?,?,?,?,?,?)",[(identity,*s) for s in scopes])
                if tuple(db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM joint_reservation WHERE campaign_id=? ORDER BY symbol",(identity,)))!=scopes:
                    raise ValueError("joint reservation custody mismatch")
        return identity
    def claim(self,identity):
        self.require_admission()
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM campaign WHERE id=?",(identity,)).fetchone():
                raise ValueError("unknown campaign")
            if db.execute("SELECT 1 FROM campaign_start WHERE campaign_id=?",(identity,)).fetchone():
                raise ValueError("campaign already started; no silent reruns")
            db.execute("INSERT INTO campaign_start VALUES (?,?)",(identity,now()))
    def begin(self,identity,label,inputs):
        self.require_admission()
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
            ceiling=db.execute("SELECT ceiling FROM budget_policy WHERE singleton=1").fetchone()[0]
            if db.execute("SELECT count(*) FROM attempt").fetchone()[0]>=ceiling:
                raise ValueError("registry lifetime trial budget exhausted")
            if db.execute("SELECT 1 FROM attempt WHERE campaign_id=? AND label=?",(identity,label)).fetchone():
                raise ValueError("duplicate trial label")
            seq=count+1
            db.execute("INSERT INTO attempt VALUES (?,?,?,?,?)",(identity,seq,label,canonical(inputs),now()))
        return seq
    def finish(self,identity,seq,status,payload):
        if status not in ("OK","FAILED"): raise ValueError("invalid status")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM campaign_end WHERE campaign_id=?",(identity,)).fetchone():
                raise ValueError("campaign finalized")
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
            plan=db.execute("SELECT plan,budget FROM campaign WHERE id=?",(identity,)).fetchone()
            if not plan: raise ValueError("unknown campaign")
            scope=db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM reservation WHERE campaign_id=?",(identity,)).fetchone()
            spec={"plan":json.loads(plan[0]),"budget":plan[1]}
            if scope is not None: spec["reservation"]=scope
            joint=db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM joint_reservation WHERE campaign_id=? ORDER BY symbol",(identity,)).fetchall()
            if joint: spec["joint_reservations"]=joint
            if digest(spec)!=identity: raise ValueError("campaign specification digest mismatch")
            rows=db.execute("SELECT a.seq,a.label,a.input,o.status,o.payload,o.digest FROM attempt a LEFT JOIN outcome o ON a.campaign_id=o.campaign_id AND a.seq=o.seq WHERE a.campaign_id=? ORDER BY a.seq",(identity,)).fetchall()
            end=db.execute("SELECT status,payload,digest FROM campaign_end WHERE campaign_id=?",(identity,)).fetchone()
        trials=[]
        for seq,label,inputs,status,payload,h in rows:
            item=json.loads(payload) if payload is not None else None
            if payload is not None and digest(item)!=h: raise ValueError("outcome digest mismatch")
            trials.append({"seq":seq,"label":label,"input":json.loads(inputs),"status":status or "STARTED_UNRESOLVED","payload":item})
        if end and digest(json.loads(end[1]))!=end[2]: raise ValueError("campaign digest mismatch")
        return {"trials":trials,"status":end[0] if end else "NOT_FINALIZED","summary":json.loads(end[1]) if end else None}
