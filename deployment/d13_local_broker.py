"""Linux local reservation broker experiment; no credential or external transport."""
import argparse
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import struct
import time
from . import r9_recovery_witness as witness
from quantedge import provider_monetary as money
from quantedge.experiment_registry import canonical,digest

MAX_REQUEST=512
DEADLINE=2
POLICY=money.policy("race")
DENIED={"status":"DENIED","external_calls":0,"actual_api_spend":0}

def request(task):
    if type(task) is not str or task not in money.TASKS:
        raise ValueError("unknown fixed task")
    return {"operation":"reserve_fixture","task":task,"policy_sha256":POLICY["sha256"],
            "request_sha256":digest({"task":task,"classification":"FIXTURE_RESERVATION_ONLY"})}

def peer_uid(conn):
    # SO_PEERCRED is a Linux kernel observation, not a caller-supplied identity.
    if not hasattr(socket,"SO_PEERCRED"):
        raise PermissionError("kernel peer credentials unavailable")
    pid,uid,gid=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
    if pid<=0 or uid<0 or gid<0:
        raise PermissionError("invalid peer identity")
    return uid

def receive(conn):
    end=time.monotonic()+DEADLINE
    raw=bytearray()
    while True:
        remaining=end-time.monotonic()
        if remaining<=0: raise TimeoutError("request deadline")
        conn.settimeout(remaining)
        b=conn.recv(MAX_REQUEST+1-len(raw))
        if not b: break
        raw.extend(b)
        if len(raw)>MAX_REQUEST: raise ValueError("request too large")
    return bytes(raw)

def dispatch(raw,ledger):
    row=witness.parse(raw)
    if type(row) is not dict or row!=request(row.get("task")) or raw!=canonical(row).encode():
        raise PermissionError("request mismatch")
    r=money.reserve(ledger,POLICY["sha256"],row["task"])
    # No invocation or secret resolution follows the reservation.
    return {"status":"RESERVED_FIXTURE_ONLY","task":r["task"],"reservation_sha256":r["sha256"],
            "reserved_micros":r["reserved_micros"],"external_calls":0,"actual_api_spend":0}

def handle(conn,allowed_uid,ledger):
    try:
        if peer_uid(conn)!=allowed_uid:
            # Drain a bounded frame so the client can receive the denial;
            # never parse or act on an unauthorized request.
            try: receive(conn)
            except (OSError,ValueError): pass
            return DENIED.copy()
        return dispatch(receive(conn),ledger)
    except (ValueError,KeyError,TypeError,UnicodeError,PermissionError,OSError,RecursionError,sqlite3.Error):
        return DENIED.copy()

def check_storage(ledger):
    p=Path(ledger)
    if p.is_symlink() or not p.is_file():
        raise PermissionError("existing private ledger required")
    if p.parent.is_symlink() or p.parent.stat().st_uid!=os.geteuid() or stat.S_IMODE(p.parent.stat().st_mode)!=0o700:
        raise PermissionError("private ledger directory required")
    s=p.stat()
    if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600:
        raise PermissionError("private ledger required")
    money.snapshot(p,POLICY["sha256"])

def serve(path,ledger,uid,connections):
    if type(uid) is not int or uid<=0 or uid==os.geteuid() or type(connections) is not int or not 1<=connections<=32:
        raise ValueError("distinct non-root worker UID and bounded connections required")
    check_storage(ledger)
    p=Path(path)
    if p.exists() or p.is_symlink(): raise FileExistsError("fresh socket required")
    if not hasattr(socket,"SO_PEERCRED"): raise PermissionError("Linux kernel credentials required")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(p))
        try:
            # Public disposable test socket. Authorization is the peer UID,
            # not a claim of filesystem isolation for the socket itself.
            p.chmod(0o666)
            server.listen(8)
            server.settimeout(20)
            for _ in range(connections):
                conn,_=server.accept()
                with conn:
                    result=handle(conn,uid,ledger)
                    conn.settimeout(DEADLINE)
                    try: conn.sendall(canonical(result).encode())
                    except OSError: pass # reservation remains encumbered
        finally:
            p.unlink()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket",required=True,type=Path)
    p.add_argument("--ledger",required=True,type=Path)
    p.add_argument("--worker-uid",required=True,type=int)
    p.add_argument("--connections",required=True,type=int)
    a=p.parse_args()
    serve(a.socket,a.ledger,a.worker_uid,a.connections)

if __name__=="__main__":
    main()
