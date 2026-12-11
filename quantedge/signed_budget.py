"""Synthetic-only dual-signature research budget prototype.

Never grants access to the production Registry, market sources, provider or
holdout. Trusted local Linux operator/storage/clock boundary, not a sandbox.
"""
from dataclasses import dataclass
from datetime import datetime,timedelta,timezone,date
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import json
import re
import sqlite3
import subprocess
from .experiment_registry import canonical,digest
from .admission import protect_dates

DOMAIN=b"QUANTEDGE-SYNTHETIC-BUDGET-V1\x00"
DER_PREFIX=bytes.fromhex("302a300506032b6570032100")
OPENSSL="/usr/bin/openssl"
ROLES=("owner","reviewer")
FIELDS={"schema","mode","policy_id","campaign_id","fixture_sha256","evidence_sha256",
        "nonce","not_before","expires","start","end","attempts"}

def hex_value(value,length):
    return isinstance(value,str) and len(value)==length and re.fullmatch("[0-9a-f]+",value) is not None

def timestamp(value):
    if not isinstance(value,str): raise ValueError("UTC timestamp required")
    t=datetime.fromisoformat(value)
    if t.utcoffset()!=timedelta(0) or t.isoformat()!=value: raise ValueError("canonical UTC timestamp required")
    return t

def current():
    return datetime.now(timezone.utc)

def clock(t):
    if not isinstance(t,datetime) or t.utcoffset()!=timedelta(0):
        raise ValueError("UTC clock required")
    return t

@dataclass(frozen=True)
class Policy:
    owner_key:str
    reviewer_key:str
    evidence_sha256:str
    ceiling:int=20
    def __post_init__(self):
        if not all(hex_value(k,64) for k in (self.owner_key,self.reviewer_key,self.evidence_sha256)):
            raise ValueError("invalid trust anchor or evidence digest")
        if self.owner_key==self.reviewer_key: raise ValueError("distinct role keys required")
        if type(self.ceiling) is not int or not 1<=self.ceiling<=2000: raise ValueError("invalid programme ceiling")
    def record(self):
        return {"schema":1,"mode":"SYNTHETIC_ONLY","owner_key":self.owner_key,
                "reviewer_key":self.reviewer_key,"evidence_sha256":self.evidence_sha256,"ceiling":self.ceiling}
    @property
    def identity(self): return digest(self.record())

def message(grant):
    return DOMAIN+canonical(grant).encode("utf-8")

def verify_signature(public_key,signature,data):
    if not hex_value(public_key,64) or not hex_value(signature,128):
        raise ValueError("invalid Ed25519 encoding")
    # Raw Ed25519 public key wrapped in the fixed RFC 8410 SPKI DER format.
    with TemporaryDirectory() as tmp:
        p=Path(tmp);(p/"key.der").write_bytes(DER_PREFIX+bytes.fromhex(public_key))
        (p/"message").write_bytes(data);(p/"signature").write_bytes(bytes.fromhex(signature))
        try:
            r=subprocess.run([OPENSSL,"pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(p/"key.der"),
                "-rawin","-in",str(p/"message"),"-sigfile",str(p/"signature")],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                timeout=5,check=False,env={"PATH":"/usr/bin:/bin","LANG":"C"})
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise PermissionError("signature verification unavailable") from exc
        if r.returncode: raise PermissionError("signature verification failed")

def validate(envelope,policy,at,*,require_active=True):
    clock(at)
    if type(envelope) is not dict or set(envelope)!={"grant","signatures"}:
        raise ValueError("invalid signed envelope")
    grant=envelope["grant"];signatures=envelope["signatures"]
    if type(grant) is not dict or set(grant)!=FIELDS or type(signatures) is not dict or set(signatures)!=set(ROLES):
        raise ValueError("invalid authorization fields")
    if type(grant["schema"]) is not int or grant["schema"]!=1 or grant["mode"]!="SYNTHETIC_ONLY":
        raise PermissionError("synthetic grants only")
    if grant["policy_id"]!=policy.identity or grant["evidence_sha256"]!=policy.evidence_sha256:
        raise PermissionError("policy or evidence mismatch")
    if not all(hex_value(grant[k],64) for k in ("campaign_id","fixture_sha256","nonce")):
        raise ValueError("invalid grant identity")
    if type(grant["attempts"]) is not int or not 1<=grant["attempts"]<=policy.ceiling:
        raise ValueError("invalid attempt allowance")
    start,end=(date.fromisoformat(grant[k]) for k in ("start","end"))
    if start.isoformat()!=grant["start"] or end.isoformat()!=grant["end"]:
        raise ValueError("canonical dates required")
    protect_dates(start,end)
    first,last=(timestamp(grant[k]) for k in ("not_before","expires"))
    if not timedelta(0)<last-first<=timedelta(hours=24):
        raise ValueError("invalid grant lifetime")
    if require_active and not first<=at<last: raise PermissionError("grant inactive or expired")
    data=message(grant)
    if len(data)>4096: raise ValueError("grant too large")
    for role in ROLES:
        verify_signature(getattr(policy,role+"_key"),signatures[role],data)
    return digest(grant)

class Budget:
    """Reserve full signed allowance atomically; never refund unused or failed attempts."""
    def __init__(self,path,policy):
        if not isinstance(policy,Policy): raise ValueError("trust policy required")
        self.path=Path(path);self.policy=policy
        if self.path.is_symlink(): raise ValueError("unsafe budget ledger")
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db,db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS grant_record(id TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                campaign TEXT UNIQUE NOT NULL, allowance INTEGER NOT NULL, envelope TEXT NOT NULL, admitted_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS trial(grant_id TEXT NOT NULL REFERENCES grant_record(id), seq INTEGER NOT NULL,
                label TEXT NOT NULL, input_sha256 TEXT NOT NULL, started_at TEXT NOT NULL,
                PRIMARY KEY(grant_id,seq), UNIQUE(grant_id,label));
            CREATE TABLE IF NOT EXISTS outcome(grant_id TEXT NOT NULL, seq INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('OK','FAILED')), result_sha256 TEXT NOT NULL, ended_at TEXT NOT NULL,
                PRIMARY KEY(grant_id,seq), FOREIGN KEY(grant_id,seq) REFERENCES trial(grant_id,seq));
            CREATE TABLE IF NOT EXISTS closed(grant_id TEXT PRIMARY KEY REFERENCES grant_record(id), reason TEXT NOT NULL, closed_at TEXT NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO policy VALUES (1,?)",(canonical(policy.record()),))
            self._check(db)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=15)
        db.execute("PRAGMA foreign_keys=ON")
        return db
    def _check(self,db):
        if db.execute("SELECT payload FROM policy WHERE singleton=1").fetchone()!=(canonical(self.policy.record()),):
            raise PermissionError("budget policy mismatch")
        allocated=db.execute("SELECT coalesce(sum(allowance),0) FROM grant_record").fetchone()[0]
        if not 0<=allocated<=self.policy.ceiling: raise ValueError("invalid reserved budget")
        return allocated
    def admit(self,envelope,*,at=None):
        at=current() if at is None else clock(at)
        identity=validate(envelope,self.policy,at);g=envelope["grant"]
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            self._reserve(db,envelope,identity,at)
        return identity
    def _reserve(self,db,envelope,identity,at):
        # Caller owns the write transaction; verify before this private method.
        g=envelope["grant"];allocated=self._check(db)
        if db.execute("SELECT 1 FROM grant_record WHERE id=? OR nonce=? OR campaign=?",(identity,g["nonce"],g["campaign_id"])).fetchone():
            raise PermissionError("grant, nonce or campaign already used")
        if allocated+g["attempts"]>self.policy.ceiling: raise PermissionError("programme reservation exhausted")
        db.execute("INSERT INTO grant_record VALUES (?,?,?,?,?,?)",
            (identity,g["nonce"],g["campaign_id"],g["attempts"],canonical(envelope),at.isoformat()))
    def _grant(self,db,identity,at):
        row=db.execute("SELECT nonce,campaign,allowance,envelope,admitted_at FROM grant_record WHERE id=?",(identity,)).fetchone()
        if not row: raise ValueError("unknown grant")
        env=json.loads(row[3]);g=env["grant"];admitted=timestamp(row[4])
        if validate(env,self.policy,at,require_active=False)!=identity or tuple(row[:3])!=(g["nonce"],g["campaign_id"],g["attempts"]) or not timestamp(g["not_before"])<=admitted<timestamp(g["expires"]):
            raise ValueError("grant custody mismatch")
        return g,admitted
    def begin(self,identity,label,input_sha256,*,at=None):
        return self._begin(identity,label,input_sha256,at=at)
    def _begin(self,identity,label,input_sha256,*,at=None,guard=None):
        supplied=at
        if not isinstance(label,str) or not re.fullmatch("[A-Za-z0-9_-]{1,80}",label) or not hex_value(input_sha256,64):
            raise ValueError("invalid trial identity")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db)
            at=current() if supplied is None else clock(supplied)
            g,admitted=self._grant(db,identity,at)
            if supplied is None:at=current()
            if guard is not None:guard(db,at)
            if not admitted<=at<timestamp(g["expires"]): raise PermissionError("grant inactive or expired")
            if db.execute("SELECT 1 FROM closed WHERE grant_id=?",(identity,)).fetchone(): raise PermissionError("grant closed")
            count=db.execute("SELECT count(*) FROM trial WHERE grant_id=?",(identity,)).fetchone()[0]
            if count>=g["attempts"]: raise PermissionError("grant budget exhausted")
            if db.execute("SELECT 1 FROM trial WHERE grant_id=? AND label=?",(identity,label)).fetchone():
                raise PermissionError("trial label already used")
            seq=count+1
            db.execute("INSERT INTO trial VALUES (?,?,?,?,?)",(identity,seq,label,input_sha256,at.isoformat()))
        return seq
    def finish(self,identity,seq,status,result_sha256,*,at=None):
        at=current() if at is None else clock(at)
        if type(seq) is not int or seq<=0 or status not in ("OK","FAILED") or not hex_value(result_sha256,64):
            raise ValueError("invalid trial outcome")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db);self._grant(db,identity,at)
            row=db.execute("SELECT started_at FROM trial WHERE grant_id=? AND seq=?",(identity,seq)).fetchone()
            if not row or at<timestamp(row[0]): raise ValueError("unknown trial or invalid outcome clock")
            if db.execute("SELECT 1 FROM outcome WHERE grant_id=? AND seq=?",(identity,seq)).fetchone():
                raise PermissionError("trial already finalized")
            db.execute("INSERT INTO outcome VALUES (?,?,?,?,?)",(identity,seq,status,result_sha256,at.isoformat()))
    def close(self,identity,reason,*,at=None):
        at=current() if at is None else clock(at)
        if not isinstance(reason,str) or not 1<=len(reason.strip())<=256: raise ValueError("closure reason required")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE");self._check(db);_,admitted=self._grant(db,identity,at)
            if at<admitted: raise ValueError("invalid closure clock")
            if db.execute("SELECT 1 FROM closed WHERE grant_id=?",(identity,)).fetchone(): raise PermissionError("grant already closed")
            db.execute("INSERT INTO closed VALUES (?,?,?)",(identity,reason,at.isoformat()))
    def inspect(self):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN")
            return self._inspect(db)
    def _inspect(self,db):
        allocated=self._check(db)
        if db.execute("PRAGMA foreign_key_check").fetchone(): raise ValueError("ledger reference mismatch")
        grants=[];at=current()
        for (identity,) in db.execute("SELECT id FROM grant_record ORDER BY id"):
            g,admitted=self._grant(db,identity,at)
            rows=db.execute("SELECT t.seq,t.label,t.input_sha256,t.started_at,o.status,o.result_sha256,o.ended_at FROM trial t LEFT JOIN outcome o ON t.grant_id=o.grant_id AND t.seq=o.seq WHERE t.grant_id=? ORDER BY t.seq",(identity,)).fetchall()
            if len(rows)>g["attempts"]: raise ValueError("grant allowance exceeded")
            trials=[]
            for i,(seq,label,inp,started,status,result,ended) in enumerate(rows,1):
                if seq!=i or not hex_value(inp,64) or not admitted<=timestamp(started)<timestamp(g["expires"]):
                    raise ValueError("trial custody mismatch")
                if status is not None and (status not in ("OK","FAILED") or not hex_value(result,64) or timestamp(ended)<timestamp(started)):
                    raise ValueError("outcome custody mismatch")
                trials.append({"seq":seq,"label":label,"input_sha256":inp,"started_at":started,
                               "status":status or "UNRESOLVED","result_sha256":result,"ended_at":ended})
            closure=db.execute("SELECT reason,closed_at FROM closed WHERE grant_id=?",(identity,)).fetchone()
            if closure and (timestamp(closure[1])<admitted or any(timestamp(t["started_at"])>timestamp(closure[1]) for t in trials)):
                raise ValueError("closure custody mismatch")
            grants.append({"grant_id":identity,"allowance":g["attempts"],"trials":trials,"closure":closure})
        return {"classification":"SYNTHETIC_ONLY","reserved":allocated,"unallocated":self.policy.ceiling-allocated,
                "started":sum(len(g["trials"]) for g in grants),"grants":grants,
                "production_admission":False,"holdout_release":False,"promotion":"BLOCKED"}
