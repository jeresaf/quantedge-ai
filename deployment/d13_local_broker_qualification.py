"""Operator-run Linux CI with distinct real UIDs, no credentials and no network."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from deployment.d13_local_broker import request,POLICY
from quantedge import provider_monetary as money
from quantedge.experiment_registry import canonical

CLIENT="""import socket,sys
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(10)
    s.connect(sys.argv[1])
    s.sendall(sys.argv[2].encode())
    s.shutdown(socket.SHUT_WR)
    data=bytearray()
    while chunk:=s.recv(4096):
        data.extend(chunk)
        if len(data)>4096: raise ValueError("response bound")
    print(data.decode())
"""

def require(condition,message):
    if not condition: raise RuntimeError(message)

def run():
    worker=pwd.getpwnam("nobody").pw_uid
    require(worker!=os.geteuid() and worker>0 and os.geteuid()!=0,"unprivileged broker and distinct worker required")
    with TemporaryDirectory(prefix="qe-d13-") as tmp:
        root=Path(tmp);root.chmod(0o755)
        private=root/"private";private.mkdir(mode=0o700)
        ledger=private/"money.db"
        money.create(ledger,"race")
        sock=root/"broker.sock"
        def start(count):
            p=subprocess.Popen([sys.executable,"-m","deployment.d13_local_broker","--socket",str(sock),
                 "--ledger",str(ledger),"--worker-uid",str(worker),"--connections",str(count)],
                 stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                until=time.monotonic()+10
                while not sock.exists() or sock.stat().st_mode&0o777!=0o666:
                    if p.poll() is not None or time.monotonic()>until: raise RuntimeError("broker startup failed")
                    time.sleep(.02)
                return p
            except BaseException:
                p.kill();p.communicate();raise
        def client(raw,authorized=True):
            prefix=["sudo","-n","-u","nobody","--"] if authorized else []
            result=subprocess.run(prefix+[sys.executable,"-c",CLIENT,str(sock),raw],
                                  capture_output=True,text=True,timeout=15,check=True)
            return json.loads(result.stdout)
        def finish(p):
            try:
                out,err=p.communicate(timeout=30)
                require(p.returncode==0,"broker failed: "+err.decode(errors="replace")[-500:])
            finally:
                if p.poll() is None:p.kill();p.communicate()
        access=subprocess.run(["sudo","-n","-u","nobody","--","test","-r",str(ledger)],timeout=10)
        require(access.returncode==1,"worker can read private ledger or access check failed")
        access=subprocess.run(["sudo","-n","-u","nobody","--","test","-w",str(ledger)],timeout=10)
        require(access.returncode==1,"worker can write private ledger or access check failed")
        before=money.snapshot(ledger,POLICY["sha256"])
        p=start(7)
        try:
            forged=dict(request(money.TASKS[0]),uid=worker)
            require(client(canonical(forged),False)["status"]=="DENIED","forged UID accepted")
            require(client(canonical(request(money.TASKS[0])),False)["status"]=="DENIED","unapproved kernel UID accepted")
            require(client(canonical(dict(request(money.TASKS[0]),operation="resolve_secret")))["status"]=="DENIED","secret operation accepted")
            require(money.snapshot(ledger,POLICY["sha256"])==before,"denial mutated ledger")
            with ThreadPoolExecutor(max_workers=4) as pool:
                replies=list(pool.map(lambda t:client(canonical(request(t))),money.TASKS))
            winners=[r for r in replies if r["status"]=="RESERVED_FIXTURE_ONLY"]
            require(len(winners)==2 and sum(r["status"]=="DENIED" for r in replies)==2,"reservation race mismatch")
            finish(p)
        finally:
            if p.poll() is None:p.kill();p.communicate()
        state=money.snapshot(ledger,POLICY["sha256"])
        require(state["encumbered_micros"]==30000 and len(state["events"])==2,"shared ledger bound mismatch")
        p=start(2)
        try:
            require(client(canonical(request(winners[0]["task"])))["status"]=="DENIED","restart replay accepted")
            other=next(t for t in money.TASKS if t not in {r["task"] for r in winners})
            require(client(canonical(request(other)))["status"]=="DENIED","restart budget reset")
            finish(p)
        finally:
            if p.poll() is None:p.kill();p.communicate()
        require(money.snapshot(ledger,POLICY["sha256"])==state,"restart denial changed ledger")
        return {"classification":"LINUX_DISTINCT_UID_LOCAL_RESERVATION_EXPERIMENT_ONLY",
                "kernel_peer_credentials":True,"broker_worker_uid_distinct":True,
                "worker_direct_ledger_read_denied":True,"worker_direct_ledger_write_denied":True,
                "unauthorized_requests_denied":3,"concurrent_contenders":4,"reservations":2,"race_denials":2,
                "restart_denials":2,"fixture_encumbered_micros":30000,"fixture_cap_micros":30000,
                "unresolved_reservations":2,"external_provider_transport":"NOT_IMPLEMENTED",
                "global_billing_enforcement":"UNVERIFIED","credential_loaded":False,"secret_resolved":False,
                "provider_connected":False,"actual_api_spend":0,"model_calls":0,"economic_evaluations":0,
                "real_orders":0,"research_admission":False,"production_admission":False,
                "release_authorized":False,"promotion":"BLOCKED"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    result=run()
    with a.output.open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
