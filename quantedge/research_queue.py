"""Durable, single-claim synthetic job queue. Trusted local SQLite and clock."""
from contextlib import closing
from datetime import timedelta
from pathlib import Path
import json
import sqlite3
from secrets import token_hex
from .signed_budget import Policy,Budget,validate,current,clock,timestamp
from .signed_pipeline import mandate,STAGES
from .experiment_registry import canonical,digest

LEASE_SECONDS=120
MAX_JOBS=2000
TERMINAL=("COMPLETE","FAILED","INTERRUPTED","EXPIRED")

class Queue:
    def __init__(self,root,policy):
        if type(policy) is not Policy: raise ValueError("synthetic policy required")
        root=Path(root)
        if root.is_symlink(): raise ValueError("unsafe queue root")
        root.mkdir(parents=True,exist_ok=True)
        self.root=root.resolve();self.policy=policy;self.path=self.root/"jobs.sqlite3"
        if self.path.is_symlink(): raise ValueError("unsafe queue ledger")
        legacy=self.root/"budget.sqlite3"
        if legacy.exists() or legacy.is_symlink():raise PermissionError("legacy separate budget requires reconciliation")
        if self.path.exists():
            with closing(self.connect()) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='queue_policy'").fetchone():
                    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='queue_v2'").fetchone():
                        raise PermissionError("legacy queue requires reconciliation")
        self.budget=Budget(self.path,policy)
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS queue_v2(id INTEGER PRIMARY KEY CHECK(id=1));
            CREATE TABLE IF NOT EXISTS queue_policy(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS job(id TEXT PRIMARY KEY, campaign TEXT UNIQUE NOT NULL, nonce TEXT UNIQUE NOT NULL,
              envelope TEXT NOT NULL, submitted TEXT NOT NULL, expires TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS claim(job_id TEXT PRIMARY KEY REFERENCES job(id), token TEXT UNIQUE NOT NULL,
              started TEXT NOT NULL, deadline TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS worker_start(job_id TEXT PRIMARY KEY REFERENCES claim(job_id), started TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS worker_activity(job_id TEXT PRIMARY KEY REFERENCES worker_start(job_id),
              last_seen TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS terminal(job_id TEXT PRIMARY KEY REFERENCES job(id),
              status TEXT NOT NULL CHECK(status IN ('COMPLETE','FAILED','INTERRUPTED','EXPIRED')),
              ended TEXT NOT NULL, evidence TEXT NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO queue_v2 VALUES (1)")
            db.execute("INSERT OR IGNORE INTO queue_policy VALUES (1,?)",(canonical(policy.record()),))
            self._check(db)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=15);db.execute("PRAGMA foreign_keys=ON");return db
    def _check(self,db):
        if db.execute("SELECT payload FROM queue_policy WHERE id=1").fetchone()!=(canonical(self.policy.record()),):
            raise PermissionError("queue policy mismatch")
    def require_operational(self):
        marker=self.root/"backup-manifest.json"
        if marker.exists() or marker.is_symlink():
            raise PermissionError("offline snapshot cannot execute research")
    def submit(self,envelope,*,at=None):
        self.require_operational()
        at=current() if at is None else clock(at)
        identity=validate(envelope,self.policy,at);g=envelope["grant"];m=mandate()
        if g["campaign_id"]!=digest(m) or g["fixture_sha256"]!=m["fixture_sha256"] or (g["start"],g["end"])!=(m["start"],m["end"]) or g["attempts"]!=len(STAGES):
            raise PermissionError("fixed synthetic mandate required")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db)
            if db.execute("SELECT count(*) FROM job").fetchone()[0]>=MAX_JOBS: raise ValueError("queue capacity")
            if db.execute("SELECT 1 FROM job WHERE id=? OR campaign=? OR nonce=?",(identity,g["campaign_id"],g["nonce"])).fetchone():
                raise PermissionError("job already submitted")
            db.execute("INSERT INTO job VALUES (?,?,?,?,?,?)",(identity,g["campaign_id"],g["nonce"],canonical(envelope),at.isoformat(),g["expires"]))
        return identity
    def _expire(self,db,at):
        # Expired claims are terminal, never returned to the queue.
        for jid,submitted,expires,started,deadline in db.execute(
            "SELECT j.id,j.submitted,j.expires,c.started,c.deadline FROM job j LEFT JOIN claim c ON j.id=c.job_id LEFT JOIN terminal t ON j.id=t.job_id WHERE t.job_id IS NULL").fetchall():
            if started is not None and at>=timestamp(deadline):
                db.execute("INSERT INTO terminal VALUES (?,?,?,?)",(jid,"INTERRUPTED",at.isoformat(),canonical({"reason":"LEASE_EXPIRED_NO_RETRY"})))
            elif started is None and at>=timestamp(expires):
                db.execute("INSERT INTO terminal VALUES (?,?,?,?)",(jid,"EXPIRED",at.isoformat(),canonical({"reason":"GRANT_EXPIRED_BEFORE_CLAIM"})))
    def recover(self,*,at=None):
        self.require_operational()
        at=current() if at is None else clock(at)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db);self._expire(db,at)
    def claim(self,*,at=None):
        self.require_operational()
        at=current() if at is None else clock(at)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db);self._expire(db,at)
            row=db.execute("SELECT j.id,j.envelope,j.submitted,j.expires FROM job j LEFT JOIN claim c ON j.id=c.job_id LEFT JOIN terminal t ON j.id=t.job_id WHERE c.job_id IS NULL AND t.job_id IS NULL ORDER BY j.submitted,j.id LIMIT 1").fetchone()
            if row is None:return None
            jid,raw,submitted,expires=row;env=json.loads(raw)
            if at<timestamp(submitted) or validate(env,self.policy,at)!=jid or env["grant"]["expires"]!=expires:
                raise ValueError("job custody or clock mismatch")
            deadline=min(at+timedelta(seconds=LEASE_SECONDS),timestamp(expires))
            token=token_hex(32)
            self.budget._reserve(db,env,jid,at)
            db.execute("INSERT INTO claim VALUES (?,?,?,?)",(jid,token,at.isoformat(),deadline.isoformat()))
        return {"job_id":jid,"token":token,"deadline":deadline.isoformat(),"envelope":env}
    def _active(self,db,jid,token,at):
        self.require_operational()
        self._check(db)
        row=db.execute("SELECT token,started,deadline FROM claim WHERE job_id=?",(jid,)).fetchone()
        if not row or row[0]!=token or not timestamp(row[1])<=at<timestamp(row[2]) or db.execute("SELECT 1 FROM terminal WHERE job_id=?",(jid,)).fetchone():
            raise PermissionError("stale or invalid claim")
    def start_worker(self,jid,token,*,at=None):
        self.require_operational()
        at=current() if at is None else clock(at)
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._active(db,jid,token,at)
            if db.execute("SELECT 1 FROM worker_start WHERE job_id=?",(jid,)).fetchone():
                raise PermissionError("worker already started")
            db.execute("INSERT INTO worker_start VALUES (?,?)",(jid,at.isoformat()))
            db.execute("INSERT INTO worker_activity VALUES (?,?)",(jid,at.isoformat()))
    def _activity(self,db,jid,token,at):
        self._active(db,jid,token,at)
        row=db.execute("SELECT started FROM worker_start WHERE job_id=?",(jid,)).fetchone()
        if not row or timestamp(row[0])>at:raise PermissionError("worker start missing")
        seen=db.execute("SELECT last_seen FROM worker_activity WHERE job_id=?",(jid,)).fetchone()
        if seen and timestamp(seen[0])>at:raise PermissionError("worker activity clock regression")
        db.execute("INSERT INTO worker_activity VALUES (?,?) ON CONFLICT(job_id) DO UPDATE SET last_seen=excluded.last_seen",(jid,at.isoformat()))
    def heartbeat(self,jid,token,*,at=None):
        self.require_operational()
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            at=current() if at is None else clock(at)
            self._activity(db,jid,token,at)
    def guard(self,jid,token):
        def check(db,at):
            self._activity(db,jid,token,at)
        return check
    def finish(self,jid,token,status,evidence,*,at=None):
        self.require_operational()
        at=current() if at is None else clock(at)
        if status not in ("COMPLETE","FAILED") or type(evidence) is not dict or len(canonical(evidence))>4096:
            raise ValueError("invalid completion")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db);self._expire(db,at)
            row=db.execute("SELECT token,started,deadline FROM claim WHERE job_id=?",(jid,)).fetchone()
            if not row or row[0]!=token or not timestamp(row[1])<=at<timestamp(row[2]) or db.execute("SELECT 1 FROM terminal WHERE job_id=?",(jid,)).fetchone():
                raise PermissionError("stale or invalid claim")
            db.execute("INSERT INTO terminal VALUES (?,?,?,?)",(jid,status,at.isoformat(),canonical(evidence)))
    def inspect(self):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN");self._check(db)
            rows=db.execute("SELECT j.id,j.campaign,j.submitted,j.expires,c.started,c.deadline,t.status,t.ended,t.evidence FROM job j LEFT JOIN claim c ON j.id=c.job_id LEFT JOIN terminal t ON j.id=t.job_id ORDER BY j.submitted,j.id").fetchall()
            return {"classification":"SYNTHETIC_JOB_QUEUE_ONLY","jobs":[{"job_id":j,"campaign_id":c,"submitted":s,"expires":e,"started":a,"deadline":d,"status":status or ("CLAIMED" if a else "QUEUED"),"ended":end,"evidence":json.loads(ev) if ev else None} for j,c,s,e,a,d,status,end,ev in rows],
                    "production_admission":False,"promotion":"BLOCKED"}
