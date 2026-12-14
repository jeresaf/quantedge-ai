"""Transactional acknowledgement of a fixed synthetic checkpoint's receipt messages."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_messaging import project,MAX_MESSAGES
from .intelligence_portability import read_checkpoint,verify_bytes,publish_file,MAX_BYTES

CLASSIFICATION="SYNTHETIC_PERSISTED_MESSAGE_ACKNOWLEDGEMENTS_ONLY"

def initial_head(transcript):
    return digest({"classification":CLASSIFICATION,"transcript_sha256":transcript["sha256"]})

def receipt(transcript,message,previous):
    body={"sequence":message["sequence"],"message_sha256":message["sha256"],
          "transcript_sha256":transcript["sha256"],"previous":previous,
          "status":"FIXTURE_ACKNOWLEDGED"}
    return dict(body,sha256=digest(body))

def read(db,expected_sha256):
    rows=db.execute("SELECT checkpoint FROM inbox LIMIT 2").fetchall()
    if len(rows)!=1 or type(rows[0][0]) is not bytes or len(rows[0][0])>MAX_BYTES:
        raise ValueError("invalid inbox checkpoint")
    state=verify_bytes(rows[0][0],expected_sha256)
    transcript=project(state)
    messages=transcript["messages"]
    rows=db.execute("SELECT seq,receipt FROM acknowledgement ORDER BY seq LIMIT ?",(MAX_MESSAGES+1,)).fetchall()
    if len(rows)>len(messages):
        raise ValueError("excess acknowledgements")
    accepted=[]
    previous=initial_head(transcript)
    for i,(seq,raw) in enumerate(rows):
        expected=receipt(transcript,messages[i],previous)
        if seq!=i+1 or raw!=canonical(expected):
            raise ValueError("invalid acknowledgement prefix")
        accepted.append(expected)
        previous=expected["sha256"]
    body={"classification":CLASSIFICATION,"checkpoint_export_sha256":expected_sha256,
          "transcript_sha256":transcript["sha256"],"task_sha256":transcript["task_sha256"],
          "checkpoint_status":state["status"],"cursor":len(accepted),"head":previous,
          "message_count":len(messages),"acknowledgements":accepted,
          "next_message":messages[len(accepted)] if len(accepted)<len(messages) else None,
          "status":"ACKNOWLEDGED" if len(accepted)==len(messages) else "PENDING",
          "agent_implementations_invoked":0,"model_calls":0,"economic_evaluations":0,
          "real_orders":0,"holdout_accessed":False,"production_admission":False,
          "promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def create(source,destination,expected_sha256):
    raw=read_checkpoint(source)
    verify_bytes(raw,expected_sha256)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-inbox-",dir=destination.parent) as tmp:
        p=Path(tmp)/"inbox.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE inbox(checkpoint BLOB NOT NULL)")
            db.execute("CREATE TABLE acknowledgement(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL)")
            db.execute("INSERT INTO inbox VALUES(?)",(raw,))
            result=read(db,expected_sha256)
        if any(Path(str(p)+suffix).exists() for suffix in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return result

def snapshot(path,expected_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,expected_sha256)

def acknowledge(path,expected_sha256,expected_cursor,expected_head,message_sha256):
    if type(expected_cursor) is not int or expected_cursor<0:
        raise ValueError("invalid acknowledgement cursor")
    for value in (expected_head,message_sha256):
        if type(value) is not str or not re.fullmatch("[0-9a-f]{64}",value):
            raise ValueError("invalid acknowledgement fingerprint")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        before=read(db,expected_sha256)
        if before["cursor"]!=expected_cursor or before["head"]!=expected_head:
            raise PermissionError("stale acknowledgement")
        message=before["next_message"]
        if message is None or message["sha256"]!=message_sha256:
            raise PermissionError("unexpected or duplicate message")
        event=receipt({"sha256":before["transcript_sha256"]},message,before["head"])
        db.execute("INSERT INTO acknowledgement VALUES(?,?)",(event["sequence"],canonical(event)))
        return read(db,expected_sha256)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("checkpoint",type=Path);c.add_argument("database",type=Path)
    c.add_argument("--sha256",required=True)
    for action in ("show","ack"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--sha256",required=True)
        if action=="ack":
            a.add_argument("--cursor",type=int,required=True)
            a.add_argument("--head",required=True)
            a.add_argument("--message",required=True)
    a=parser.parse_args()
    if a.action=="create":
        result=create(a.checkpoint,a.database,a.sha256)
    elif a.action=="show":
        result=snapshot(a.database,a.sha256)
    else:
        result=acknowledge(a.database,a.sha256,a.cursor,a.head,a.message)
    print(canonical(result))

if __name__=="__main__":
    main()
