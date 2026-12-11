"""Offline terminal research snapshot; no authority to replace a live ledger.

Trusted local operator must stop all direct queue writers and workers first.
"""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import re
import sqlite3
import stat
from .experiment_registry import canonical, digest
from .research_queue import Queue, TERMINAL
from .scheduler_evidence import reconcile, payload, FILES
from .supervisor_lock import ownership

MAX_FILE = 32*1024*1024
MAX_TOTAL = 512*1024*1024
MAX_FILES = 10000
MANIFEST = "backup-manifest.json"

def _record(path, target=None):
    if path.is_symlink():
        raise ValueError("unsafe snapshot member")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as src:
        info=os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_FILE:
            raise ValueError("unsafe or oversized snapshot member")
        h=sha256()
        size=0
        with (target.open("xb") if target else open(os.devnull,"wb")) as out:
            for chunk in iter(lambda:src.read(65536),b""):
                size+=len(chunk)
                if size>MAX_FILE:
                    raise ValueError("snapshot member limit")
                h.update(chunk)
                out.write(chunk)
        if size!=info.st_size:
            raise ValueError("snapshot member changed")
    return {"bytes":size,"sha256":h.hexdigest()}

def _members(root):
    names=[]
    for p in root.iterdir():
        if p.name in ("scheduler.lock",MANIFEST):
            continue
        if p.name=="jobs.sqlite3":
            names.append(p.name)
        elif re.fullmatch(r"job-[0-9a-f]{64}",p.name) and not p.is_symlink() and p.is_dir():
            for child in p.iterdir():
                if child.name not in FILES:
                    raise ValueError("unexpected research evidence member")
                names.append(p.name+"/"+child.name)
        else:
            raise ValueError("unexpected snapshot member: "+p.name)
    if "jobs.sqlite3" not in names or len(names)>MAX_FILES:
        raise ValueError("snapshot inventory limit or missing ledger")
    return sorted(names)

def _copy(src,dst,names):
    records={}
    total=0
    for name in names:
        target=dst/name
        target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        record=_record(src/name,target)
        target.chmod(0o600)
        total+=record["bytes"]
        if total>MAX_TOTAL:
            raise ValueError("snapshot total limit")
        records[name]=record
    return records

def _check(root,policy):
    # Validate copied ledger rather than migrate or repair it.
    path=root/"jobs.sqlite3"
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
            raise ValueError("snapshot SQLite integrity failure")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("snapshot foreign-key failure")
    q=Queue(root,policy)
    state=reconcile(q)
    if not state["jobs"] or any(j["status"] not in TERMINAL for j in state["jobs"]):
        raise PermissionError("terminal-only nonempty snapshot required")
    known={"job-"+j["job_id"] for j in state["jobs"]}
    if any(p.name.startswith("job-") and p.name not in known for p in root.iterdir()):
        raise ValueError("unassociated evidence directory")
    completed={j["job_id"]:digest(payload(q,j["job_id"])) for j in state["jobs"] if j["status"]=="COMPLETE"}
    return {"policy_id":policy.identity,"reserved":state["reserved"],
            "started":state["started"],"state_sha256":digest(state),"completed":completed}

def _destination(source,destination):
    destination=Path(destination)
    if destination.is_symlink() or destination.exists():
        raise FileExistsError("fresh destination required")
    dest=destination.resolve()
    source=source.resolve()
    if source==dest or source in dest.parents or dest in source.parents:
        raise ValueError("separate snapshot destination required")
    if not dest.parent.is_dir():
        raise ValueError("destination parent must exist")
    return dest

def backup(queue,destination):
    if type(queue) is not Queue:
        raise ValueError("synthetic queue required")
    root=queue.root
    dest=_destination(root,destination)
    with ownership(root), TemporaryDirectory(dir=dest.parent,prefix=".backup-") as temp:
        stage=Path(temp)/"snapshot"
        stage.mkdir(mode=0o700)
        # No journal/WAL sidecars or active writer are permitted in offline mode.
        names=_members(root)
        records=_copy(root,stage,names)
        summary=_check(stage,queue.policy)
        if names!=_members(root) or records!={n:_record(root/n) for n in names}:
            raise ValueError("source changed during backup")
        if records!={n:_record(stage/n) for n in names}:
            raise ValueError("validation changed snapshot")
        body={"schema":1,"classification":"TERMINAL_SYNTHETIC_SNAPSHOT_ONLY",
              "files":records,"summary":summary,"production_admission":False}
        raw=canonical(body).encode()
        (stage/MANIFEST).write_bytes(raw)
        (stage/MANIFEST).chmod(0o600)
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("destination appeared")
        os.rename(stage,dest)
        return sha256(raw).hexdigest()

def restore(source,destination,policy,*,expected_sha256):
    source=Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError("unsafe backup directory")
    dest=_destination(source,destination)
    manifest=source/MANIFEST
    record=_record(manifest)
    with manifest.open("rb") as stream:
        raw=stream.read(MAX_FILE+1)
    if len(raw)>MAX_FILE or record["sha256"]!=expected_sha256 or sha256(raw).hexdigest()!=expected_sha256:
        raise ValueError("backup manifest digest mismatch")
    body=json.loads(raw)
    if body.get("schema")!=1 or body.get("classification")!="TERMINAL_SYNTHETIC_SNAPSHOT_ONLY" or body.get("production_admission") is not False:
        raise ValueError("invalid backup manifest")
    names=_members(source)
    if sorted(body["files"])!=names:
        raise ValueError("backup inventory mismatch")
    with TemporaryDirectory(dir=dest.parent,prefix=".restore-") as temp:
        stage=Path(temp)/"snapshot"
        stage.mkdir(mode=0o700)
        records=_copy(source,stage,names)
        if records!=body["files"]:
            raise ValueError("backup member digest mismatch")
        if _check(stage,policy)!=body["summary"] or records!={n:_record(stage/n) for n in names}:
            raise ValueError("restored state mismatch")
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("destination appeared")
        (stage/MANIFEST).write_bytes(raw)
        (stage/MANIFEST).chmod(0o600)
        os.rename(stage,dest)
    return body["summary"]
