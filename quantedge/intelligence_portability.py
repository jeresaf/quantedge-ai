"""Portable fixed-fixture supervisor receipts; no model or research authority."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory

from .experiment_registry import canonical
from .intelligence_architecture import rehearse
from .intelligence_checkpoint import advance, create, snapshot, validate, view

FORMAT="QUANTEDGE_SYNTHETIC_CHECKPOINT_V1"
MAX_BYTES=65536

def verify_bytes(raw,expected_sha256):
    if not isinstance(raw,bytes) or not 0<len(raw)<=MAX_BYTES:
        raise ValueError("bounded checkpoint bytes required")
    if type(expected_sha256) is not str or not re.fullmatch("[0-9a-f]{64}",expected_sha256):
        raise ValueError("expected checkpoint SHA-256 required")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_sha256):
        raise ValueError("checkpoint fingerprint mismatch")
    try:
        envelope=json.loads(raw)
        if type(envelope) is not dict or set(envelope)!={"format","state"} or envelope["format"]!=FORMAT:
            raise ValueError("unsupported checkpoint envelope")
        state=envelope["state"]
        if type(state) is not dict or type(state.get("task")) is not dict or type(state.get("events")) is not list:
            raise ValueError("invalid checkpoint state")
        plan=rehearse(state["task"]["scenario"])
        events=state["events"]
        status=validate(plan,events)
        # Rebuild from the reviewed plan, not supplied counters or authority.
        # Canonical byte equality also distinguishes booleans from integers.
        normalized=[]
        for i,event in enumerate(events):
            if status=="CANCELLED" and i==len(events)-1:
                from .intelligence_checkpoint import cancel_receipt
                normalized.append(cancel_receipt(plan,normalized))
            else:
                normalized.append(plan["events"][i])
        expected=view(plan,normalized,status)
        if canonical(expected)!=canonical(state):
            raise ValueError("checkpoint state differs from reference")
        if raw!=(canonical({"format":FORMAT,"state":expected})+"\n").encode():
            raise ValueError("noncanonical checkpoint encoding")
    except (KeyError,TypeError,UnicodeError,RecursionError) as exc:
        raise ValueError("invalid checkpoint structure") from exc
    return expected

def read_checkpoint(path):
    # Trusted local directory; refuse links, special files and oversized input.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=MAX_BYTES:
            raise ValueError("bounded regular checkpoint file required")
        raw=stream.read(MAX_BYTES+1)
    return raw

def verify(path,expected_sha256):
    return verify_bytes(read_checkpoint(path),expected_sha256)

def publish_file(temp,destination):
    # Same filesystem, no overwrite. Atomic visibility, not a power-loss claim.
    with temp.open("rb") as stream:
        os.fsync(stream.fileno())
    os.link(temp,destination,follow_symlinks=False)

def export(database,destination):
    state=snapshot(database)
    raw=(canonical({"format":FORMAT,"state":state})+"\n").encode()
    checksum=hashlib.sha256(raw).hexdigest()
    verify_bytes(raw,checksum)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-checkpoint-",dir=destination.parent) as tmp:
        p=Path(tmp)/"export.json"
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
        publish_file(p,destination)
    return {"classification":"SYNTHETIC_CHECKPOINT_EXPORT_ONLY","checkpoint_sha256":checksum,
            "cursor":state["cursor"],"head":state["head"],"status":state["status"],
            "production_admission":False,"promotion":"BLOCKED"}

def restore(source,destination,expected_sha256):
    state=verify(source,expected_sha256)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-checkpoint-",dir=destination.parent) as tmp:
        p=Path(tmp)/"restored.db"
        current=create(p,state["task"]["scenario"])
        for index,event in enumerate(state["events"]):
            cancel=state["status"]=="CANCELLED" and index==len(state["events"])-1
            current=advance(p,current["cursor"],current["head"],cancel=cancel)
            if current["events"][-1]!=event:
                raise ValueError("restored transition differs")
        if snapshot(p)!=state:
            raise ValueError("restored state differs")
        if any(Path(str(p)+suffix).exists() for suffix in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return state

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    e=sub.add_parser("export")
    e.add_argument("database",type=Path)
    e.add_argument("destination",type=Path)
    for action in ("verify","restore"):
        p=sub.add_parser(action)
        p.add_argument("source",type=Path)
        if action=="restore":
            p.add_argument("destination",type=Path)
        p.add_argument("--sha256",required=True)
    a=parser.parse_args()
    if a.action=="export":
        result=export(a.database,a.destination)
    elif a.action=="verify":
        result=verify(a.source,a.sha256)
    else:
        result=restore(a.source,a.destination,a.sha256)
    print(canonical(result))

if __name__=="__main__":
    main()
