"""Actual mTLS-to-PostgreSQL end-to-end fixture experiment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from .d13_mtls_qualification import ca,leaf,require
from .d13_mtls_reservation import server_context,client_context,fingerprint,serve_requests,exchange
from .d13_pg_reservation_adapter import Authority
from .d13_postgres_authority import Harness,TASKS
from .d13_local_broker import request
from quantedge.experiment_registry import canonical

def qualification(port):
    h=Harness(port)
    h.prepare(Path(__file__).with_name("d13_postgres_authority.sql").read_text())
    a=Authority(port,"qe_broker_a",1,h.passwords["qe_broker_a"])
    b=Authority(port,"qe_broker_b",2,h.passwords["qe_broker_b"])
    with TemporaryDirectory(prefix="qe-tls-pg-") as d:
        root=Path(d)
        trust=ca(root,"fixture-root")
        server=leaf(root,"server",trust,True)
        old=leaf(root,"worker-old",trust)
        new=leaf(root,"worker-new",trust)
        ctx=server_context(*server,trust[0])
        clients={name:client_context(trust[0],*pair) for name,pair in (("old",old),("new",new))}
        def batch(authority,pin,cases,parallel=False):
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1",0));listener.listen(8)
                endpoint=listener.getsockname()[1]
                def invoke(case):
                    who,row=case
                    raw=exchange(endpoint,clients[who],canonical(row).encode())
                    return json.loads(raw)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(serve_requests,listener,ctx,pin,len(cases),authority.dispatch)
                    if parallel:
                        with ThreadPoolExecutor(max_workers=len(cases)) as workers:
                            replies=list(workers.map(invoke,cases))
                    else:
                        replies=list(map(invoke,cases))
                    return replies,future.result(timeout=20)
        pin_a,pin_b=fingerprint(old[0]),fingerprint(new[0])
        initial=h.state()
        replies,stats=batch(a,pin_a,[("new",request("fixture-a")),
                         ("old",dict(request("fixture-a"),operation="resolve_secret"))])
        require([r["status"] for r in replies]==["DENIED","DENIED"] and stats["pin_denied"]==1
                and h.state()==initial,"negative transport mutated database")
        replies,_=batch(a,pin_a,[("old",request("fixture-a"))])
        require(replies[0]["status"]=="RESERVED_FIXTURE_ONLY" and h.state()["encumbered_micros"]==15000,
                "first TLS reservation failed")
        require(h.switch(1,"qe_broker_b")=="2","handover failed")
        before=h.state()
        replies,_=batch(a,pin_a,[("old",request("fixture-b"))])
        require(replies[0]["status"]=="DENIED" and h.state()==before,"stale authenticated broker not fenced")
        replies,stats=batch(b,pin_b,[("old",request("fixture-b")),("new",request("fixture-a"))])
        require([r["status"] for r in replies]==["DENIED","DENIED"] and stats["pin_denied"]==1
                and h.state()==before,"rotation or duplicate denial mutated state")
        replies,_=batch(b,pin_b,[("new",request(task)) for task in TASKS[1:]],True)
        winners=[r["task"] for r in replies if r["status"]=="RESERVED_FIXTURE_ONLY"]
        require(len(winners)==1 and sum(r["status"]=="DENIED" for r in replies)==2,"race mismatch")
        final=h.state()
        require(final["reservations"]==2 and final["encumbered_micros"]==30000
                and final["unresolved"]==2 and final["epoch"]==2,"central liability mismatch")
        # Disable only the disposable broker's database login. TLS still
        # authenticates but the failed DB connection is conservatively uncertain.
        h.call("postgres","ALTER ROLE qe_broker_b NOLOGIN;")
        replies,_=batch(b,pin_b,[("new",request("fixture-c"))])
        require(replies[0]["status"]=="UNCERTAIN_NO_RETRY" and h.state()==final,
                "database authentication outage was not fail-closed")
    return {"classification":"LOOPBACK_MTLS_POSTGRESQL_RESERVATION_INTEGRATION_ONLY",
            "tls_version":"TLSv1.3","authenticated_database_principals":2,
            "initial_denials":2,"stale_authenticated_broker_denied":True,
            "old_certificate_denied":True,"duplicate_denied":True,
            "concurrent_contenders":3,"race_winners":1,"race_denials":2,
            "database_authentication_failure":"UNCERTAIN_NO_RETRY",
            "fixture_encumbered_micros":30000,"fixture_cap_micros":30000,
            "unresolved_reservations":2,"handover_epochs":[1,2],
            "physical_db_failover":"UNVERIFIED","production_workload_identity":"UNVERIFIED",
            "provider_connected":False,"credential_loaded":False,"actual_api_spend":0,
            "model_calls":0,"economic_evaluations":0,"real_orders":0,
            "holdout_release_authorized":False,"research_admission":False,
            "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port",type=int,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();r=qualification(a.port)
    with a.output.open("x") as f:json.dump(r,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(r,sort_keys=True))
