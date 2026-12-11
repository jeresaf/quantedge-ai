"""Bounded offline archive snapshots. Stop all acquisition writers first."""
from contextlib import closing
from datetime import date, datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import re
import sqlite3
from .bulk_data import verified_snapshot
from .market_data import ArchiveSpec
from .experiment_registry import canonical,digest
from .research_backup import _copy,_record,_destination,MAX_FILES,MAX_FILE,MANIFEST
from .supervisor_lock import ownership

FILES={"source.zip","source.CHECKSUM","candles.jsonl","manifest.json"}
CLASSIFICATION="STRUCTURAL_ARCHIVE_SNAPSHOT_ONLY"

def inventory(root):
    names=[]
    for p in root.iterdir():
        if p.name in ("scheduler.lock",MANIFEST):
            continue
        if p.name in ("catalog.sqlite3","maintenance.sqlite3"):
            names.append(p.name)
        elif re.fullmatch("[0-9a-f]{64}",p.name) and p.is_dir() and not p.is_symlink():
            if {c.name for c in p.iterdir()}!=FILES:
                raise ValueError("unexpected archive members")
            names.extend(p.name+"/"+name for name in FILES)
        else:
            raise ValueError("unexpected archive snapshot member")
    if "catalog.sqlite3" not in names or len(names)>MAX_FILES:
        raise ValueError("missing catalog or inventory limit")
    return sorted(names)

def connect(path):
    return sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)

def check(root):
    with closing(connect(root/"catalog.sqlite3")) as db:
        if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
            raise ValueError("catalog integrity failure")
        rows=db.execute("SELECT symbol,interval,day,dataset_id FROM archive_pin ORDER BY symbol,interval,day LIMIT ?",(MAX_FILES+1,)).fetchall()
    if not rows or len(rows)>MAX_FILES:
        raise ValueError("empty or oversized catalog")
    expected=set()
    for symbol,interval,day,identity in rows:
        parsed=date.fromisoformat(day)
        if parsed.isoformat()!=day or parsed>=datetime.now(timezone.utc).date():
            raise ValueError("invalid catalog date")
        verified_snapshot(root,ArchiveSpec(symbol,interval,parsed),identity)
        expected.add(identity)
    actual={p.name for p in root.iterdir() if re.fullmatch("[0-9a-f]{64}",p.name)}
    if actual!=expected:
        raise ValueError("unassociated archive version requires reconciliation")
    history=root/"maintenance.sqlite3"
    if history.exists():
        with closing(connect(history)) as db:
            if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                raise ValueError("history integrity failure")
            if db.execute("SELECT 1 FROM cycle WHERE outcome='RUNNING' LIMIT 1").fetchone():
                raise PermissionError("unfinished maintenance cycle")
    return {"pins":len(rows),"datasets":len(expected),"catalog_sha256":digest(rows)}

def backup(root,destination):
    root=Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe archive root")
    dest=_destination(root,destination)
    with ownership(root), TemporaryDirectory(dir=dest.parent,prefix=".archive-backup-") as temp:
        stage=Path(temp)/"snapshot"
        stage.mkdir(mode=0o700)
        names=inventory(root)
        records=_copy(root,stage,names)
        summary=check(stage)
        if inventory(root)!=names or records!={n:_record(root/n) for n in names}:
            raise ValueError("archive source changed")
        if records!={n:_record(stage/n) for n in names}:
            raise ValueError("snapshot validation changed bytes")
        body={"schema":1,"classification":CLASSIFICATION,"files":records,
              "summary":summary,"production_admission":False}
        raw=canonical(body).encode()
        (stage/MANIFEST).write_bytes(raw)
        (stage/MANIFEST).chmod(0o600)
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("destination appeared")
        os.rename(stage,dest)
        return sha256(raw).hexdigest()

def restore(source,destination,*,expected_sha256):
    source=Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError("unsafe archive snapshot")
    dest=_destination(source,destination)
    manifest=source/MANIFEST
    record=_record(manifest)
    with manifest.open("rb") as f:
        raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE or record["sha256"]!=expected_sha256 or sha256(raw).hexdigest()!=expected_sha256:
        raise ValueError("archive manifest digest mismatch")
    body=json.loads(raw)
    if body.get("schema")!=1 or body.get("classification")!=CLASSIFICATION or body.get("production_admission") is not False:
        raise ValueError("invalid archive manifest")
    names=inventory(source)
    if names!=sorted(body["files"]):
        raise ValueError("archive inventory mismatch")
    with TemporaryDirectory(dir=dest.parent,prefix=".archive-restore-") as temp:
        stage=Path(temp)/"snapshot"
        stage.mkdir(mode=0o700)
        records=_copy(source,stage,names)
        if records!=body["files"] or check(stage)!=body["summary"]:
            raise ValueError("archive snapshot mismatch")
        if records!={n:_record(stage/n) for n in names}:
            raise ValueError("archive validation changed bytes")
        (stage/MANIFEST).write_bytes(raw)
        (stage/MANIFEST).chmod(0o600)
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("destination appeared")
        os.rename(stage,dest)
    return body["summary"]
