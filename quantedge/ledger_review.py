"""Read-only independent structural review of a retained experiment SQLite ledger.

Checks internal consistency, not external authenticity or statistical validity.
Never initializes or modifies a source database. Trusted local file boundary.
"""
from contextlib import closing
from pathlib import Path
import sqlite3
import json
import re
from .experiment_registry import digest
from datetime import date

MAX_BYTES=128*1024*1024
MAX_ROWS=100000
SYMBOLS=("BTCUSDT","ETHUSDT")

def hash_id(x):
    return isinstance(x,str) and re.fullmatch("[0-9a-f]{64}",x) is not None

def scope_record(scope):
    if len(scope)!=5 or scope[0] not in SYMBOLS:
        raise ValueError("invalid market scope")
    ds,de,hs,he=(date.fromisoformat(x) for x in scope[1:])
    if not ds<=de<hs<=he: raise ValueError("invalid date scope")
    return tuple(scope)

def payload(raw,h):
    obj=json.loads(raw)
    if not hash_id(h) or digest(obj)!=h: raise ValueError("payload digest mismatch")
    return obj

def review(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        raise ValueError("existing bounded ledger required")
    # Refuse sidecars: caller must supply a closed, consistent SQLite backup.
    if any(Path(str(path)+s).exists() for s in ("-wal","-journal","-shm")):
        raise ValueError("closed standalone ledger required")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if db.execute("PRAGMA quick_check").fetchall()!=[("ok",)] or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("database integrity failure")
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required={"budget_policy","campaign","reservation","campaign_start","attempt","outcome","campaign_end"}
        if not required<=tables: raise ValueError("unsupported registry schema")
        joint="joint_reservation" in tables
        # Legacy ledgers predate the joint reservation table.
        ceiling=db.execute("SELECT ceiling FROM budget_policy WHERE singleton=1").fetchone()
        if not ceiling or type(ceiling[0]) is not int or not 1<=ceiling[0]<=MAX_ROWS: raise ValueError("invalid budget")
        counts={t:db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in required}
        if any(n>MAX_ROWS for n in counts.values()) or counts["attempt"]>ceiling[0]:
            raise ValueError("ledger exceeds review bounds")
        campaigns=[];total=0;good=bad=unresolved=0
        for cid,raw,budget in db.execute("SELECT id,plan,budget FROM campaign ORDER BY id"):
            if not hash_id(cid) or type(budget) is not int or not 1<=budget<=2000: raise ValueError("invalid campaign")
            spec={"plan":json.loads(raw),"budget":budget}
            single=db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM reservation WHERE campaign_id=?",(cid,)).fetchone()
            multi=db.execute("SELECT symbol,dev_start,dev_end,hold_start,hold_end FROM joint_reservation WHERE campaign_id=? ORDER BY symbol",(cid,)).fetchall() if joint else []
            if single and multi: raise ValueError("ambiguous scope")
            if single: spec["reservation"]=scope_record(single)
            if multi:
                if tuple(s[0] for s in multi)!=SYMBOLS: raise ValueError("invalid joint scope")
                spec["joint_reservations"]=[scope_record(s) for s in multi]
            if digest(spec)!=cid: raise ValueError("campaign identity mismatch")
            started=db.execute("SELECT 1 FROM campaign_start WHERE campaign_id=?",(cid,)).fetchone() is not None
            rows=db.execute("SELECT a.seq,a.label,a.input,o.status,o.payload,o.digest FROM attempt a LEFT JOIN outcome o ON a.campaign_id=o.campaign_id AND a.seq=o.seq WHERE a.campaign_id=? ORDER BY a.seq",(cid,)).fetchall()
            if len(rows)>budget or rows and not started: raise ValueError("attempt admission mismatch")
            trials=[];labels=set()
            for i,(seq,label,inputs,status,raw,h) in enumerate(rows,1):
                if seq!=i or not isinstance(label,str) or not label or label in labels: raise ValueError("attempt sequence mismatch")
                labels.add(label)
                item={"seq":seq,"label":label,"input":json.loads(inputs),"status":status or "STARTED_UNRESOLVED"}
                if status is None:
                    if raw is not None or h is not None: raise ValueError("unresolved payload")
                    unresolved+=1
                elif status in ("OK","FAILED"):
                    obj=payload(raw,h);item["payload_sha256"]=h
                    if status=="OK": good+=1
                    else: bad+=1
                    if isinstance(obj,dict) and "bar_returns" in obj:
                        if obj.get("bar_return_count")!=len(obj["bar_returns"]) or digest(obj["bar_returns"])!=obj.get("bar_returns_sha256"):
                            raise ValueError("return vector custody mismatch")
                else: raise ValueError("invalid attempt outcome")
                trials.append(item)
            end=db.execute("SELECT status,payload,digest FROM campaign_end WHERE campaign_id=?",(cid,)).fetchone()
            status=end[0] if end else "NOT_FINALIZED"
            if end:
                if not started or status not in ("COMPLETE","FAILED"): raise ValueError("invalid campaign closure")
                summary=payload(end[1],end[2])
                if status=="COMPLETE" and (not rows or any(t["status"]!="OK" for t in trials)):
                    raise ValueError("incomplete successful campaign")
                if isinstance(summary,dict) and "campaign_id" in summary and summary["campaign_id"]!=cid:
                    raise ValueError("summary campaign mismatch")
                if isinstance(summary,dict) and "attempts" in summary and summary["attempts"]!=len(rows):
                    raise ValueError("summary attempt mismatch")
            total+=len(rows)
            campaigns.append({"campaign_id":cid,"status":status,"budget":budget,"attempts":len(rows),
                              "scopes":multi or ([single] if single else []),
                              "summary_sha256":end[2] if end else None,"trials_sha256":digest(trials)})
        if total!=counts["attempt"] or good+bad!=counts["outcome"] or good+bad+unresolved!=total:
            raise ValueError("unaccounted attempts")
        # Independently check reservation conflicts within this ledger.
        seen=[]
        for c in campaigns:
            for scope in c["scopes"]:
                s,ds,de,hs,he=scope
                for old,ods,ode,ohs,ohe in seen:
                    if s==old and (ds<=ohe and ohs<=de or hs<=ode and ods<=he or hs<=ohe and ohs<=he):
                        raise ValueError("holdout scope conflict")
                seen.append(scope)
    result={"schema":1,"classification":"STRUCTURAL_REVIEW_ONLY","campaigns":campaigns,
            "attempts":total,"ok":good,"failed":bad,"unresolved":unresolved,"ceiling":ceiling[0],
            "external_authenticity":"UNVERIFIED","promotion":"BLOCKED"}
    return dict(result,review_sha256=digest(result))
