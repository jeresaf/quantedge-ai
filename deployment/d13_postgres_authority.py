"""Disposable PostgreSQL multi-session fixture qualification via authenticated psql.
No external provider requests, actual credentials, or real spending.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import subprocess

ROLES=("qe_money_control","qe_broker_a","qe_broker_b","qe_money_audit","qe_worker")
TASKS=("fixture-a","fixture-b","fixture-c","fixture-d")

def require(ok,message):
    if not ok: raise RuntimeError(message)

class Harness:
    def __init__(self,port):
        self.port=port
        self.passwords={r:secrets.token_hex(32) for r in ROLES}
        self.admin=os.environ["QE_PG_ADMIN_PASSWORD"]
        self.db="qe_money_fixture"
    def call(self,role,sql,*,db=None,denied=False,password=None):
        env=dict(os.environ,PGPASSWORD=password if password is not None else
                 (self.admin if role=="postgres" else self.passwords[role]),
                 PGCONNECT_TIMEOUT="5",PGOPTIONS="-c statement_timeout=10000")
        # Do not print connection strings, passwords, SQL provisioning text or stderr.
        result=subprocess.run(["psql","-X","-w","-h","127.0.0.1","-p",str(self.port),
             "-U",role,"-d",db or self.db,"-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-Atq"],
             input=sql,text=True,capture_output=True,timeout=20,env=env)
        if denied:
            require(result.returncode!=0 and "42501" in result.stderr,"expected authorization denial for "+role)
            return None
        require(result.returncode==0,"database command failed for "+role)
        return result.stdout.strip()
    def prepare(self,schema):
        self.call("postgres","CREATE DATABASE qe_money_fixture;",db="postgres")
        self.call("postgres",schema)
        # Generated hex passwords are safe SQL literals; never retained in evidence.
        for r,p in self.passwords.items():
            self.call("postgres",f"ALTER ROLE {r} LOGIN PASSWORD '{p}';")
        # Restrict connection to these dedicated principals and remove public schema CREATE.
        self.call("postgres","REVOKE CONNECT ON DATABASE qe_money_fixture FROM PUBLIC; "
                  "REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE qe_money_fixture TO "
                  +",".join(ROLES)+";")
    def state(self):
        return json.loads(self.call("qe_money_audit","SELECT qe_money.snapshot();"))
    def reserve(self,role,epoch,task,denied=False):
        return self.call(role,f"SELECT qe_money.reserve({epoch},'{task}');",denied=denied)
    def switch(self,epoch,role,denied=False):
        return self.call("qe_money_control",f"SELECT qe_money.switch_broker({epoch},'{role}');",denied=denied)
    def race(self,role,epoch,tasks):
        # Explicitly preserve SQLSTATE for each first-and-only request.
        def once(task):
            env=dict(os.environ,PGPASSWORD=self.passwords[role],PGCONNECT_TIMEOUT="5",
                     PGOPTIONS="-c statement_timeout=10000")
            r=subprocess.run(["psql","-X","-w","-h","127.0.0.1","-p",str(self.port),
                 "-U",role,"-d",self.db,"-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-Atq"],
                 input=f"SELECT qe_money.reserve({epoch},'{task}');",text=True,capture_output=True,timeout=20,env=env)
            if r.returncode==0 and r.stdout.strip()=="RESERVED_FIXTURE_ONLY":return task,True
            require(r.returncode!=0 and "42501" in r.stderr,"unexpected contender failure")
            return task,False
        with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            return list(pool.map(once,tasks))

def qualification(port,schema):
    h=Harness(port);h.prepare(schema)
    initial=h.state()
    require(initial["epoch"]==1 and initial["encumbered_micros"]==0,"bad initial state")
    h.call("qe_worker","SELECT qe_money.reserve(1,'fixture-a');",denied=True)
    h.call("qe_broker_a","SELECT * FROM qe_money.reservation;",denied=True)
    h.call("qe_broker_a","UPDATE qe_money.authority SET encumbered=0;",denied=True)
    h.call("qe_broker_a","SELECT qe_money.switch_broker(1,'qe_broker_b');",denied=True)
    h.call("qe_broker_a","SELECT qe_money.settle_fixture('fixture-a',NULL,NULL,NULL,NULL,NULL);",denied=True)
    h.call("qe_broker_a","SET ROLE qe_broker_b;",denied=True)
    h.reserve("qe_broker_b",1,"fixture-a",denied=True)
    require(h.state()==initial,"unauthorized actions changed state")
    require(h.reserve("qe_broker_a",1,"fixture-a")=="RESERVED_FIXTURE_ONLY","first reserve failed")
    # Commit before handover; stale writer and even a guessed current epoch must fail.
    require(h.switch(1,"qe_broker_b")=="2","handover failed")
    h.switch(1,"qe_broker_a",denied=True)
    h.reserve("qe_broker_a",1,"fixture-b",denied=True)
    h.reserve("qe_broker_a",2,"fixture-b",denied=True)
    h.reserve("qe_broker_b",2,"fixture-a",denied=True)
    replies=h.race("qe_broker_b",2,TASKS[1:])
    winners=[t for t,ok in replies if ok]
    require(len(winners)==1,"shared ceiling race mismatch")
    reserved=h.state()
    require(reserved["reservations"]==2 and reserved["encumbered_micros"]==30000
            and reserved["unresolved"]==2 and reserved["handovers"]==1,"reservation evidence mismatch")
    # Settle one fabricated invoice without refund, and record a real accounting
    # discrepancy in fixture amounts; actual provider bill authentication absent.
    require(h.call("qe_money_audit","SELECT qe_money.settle_fixture('fixture-a','invoice-a',100,50,0,702);")
            =="RECONCILED_FIXTURE","normal reconciliation failed")
    task=winners[0]
    h.call("qe_money_audit",f"SELECT qe_money.settle_fixture('{task}','invoice-a',2001,1000,1000,40000);",denied=True)
    require(h.call("qe_money_audit",f"SELECT qe_money.settle_fixture('{task}','invoice-b',2001,1000,1000,40000);")
            =="DISCREPANCY","discrepancy not recorded")
    final=h.state()
    require(final["encumbered_micros"]==55000 and final["over_cap_micros"]==25000
            and final["frozen"] is True and final["outcomes"]==2 and final["unresolved"]==0,
            "discrepancy liability mismatch")
    require(h.switch(2,"qe_broker_a")=="3","second handover failed")
    h.reserve("qe_broker_a",3,next(t for t in TASKS if t not in ("fixture-a",task)),denied=True)
    h.call("qe_money_audit","SELECT qe_money.settle_fixture('fixture-a','invoice-c',0,0,0,0);",denied=True)
    last=h.state()
    require(last["frozen"] and last["encumbered_micros"]==55000 and last["epoch"]==3,
            "handover reset freeze or liability")
    return {"classification":"POSTGRESQL_MULTI_SESSION_FIXTURE_AUTHORITY_ONLY",
            "postgres_version":h.call("postgres","SHOW server_version;"),
            "distinct_authenticated_database_principals":5,"unauthorized_initial_operations_denied":7,
            "stale_epoch_and_old_principal_denials":3,"duplicate_task_denied":True,
            "concurrent_contenders":3,"race_winners":1,"race_denials":2,
            "fixture_reservations":2,"fixture_cap_micros":30000,"fixture_encumbered_after_reservation":30000,
            "fixture_final_encumbered_micros":55000,"fixture_over_cap_micros":25000,"terminal_freeze":True,
            "handover_epochs":[1,2,3],"provider_invoice_authenticated":False,
            "database_node_failover":"UNVERIFIED","multi_host_enforcement":"UNVERIFIED",
            "provider_connected":False,"credential_loaded":False,"actual_api_spend":0,"model_calls":0,
            "economic_evaluations":0,"real_orders":0,"holdout_release_authorized":False,
            "research_admission":False,"production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port",type=int,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    schema=Path(__file__).with_name("d13_postgres_authority.sql").read_text()
    result=qualification(a.port,schema)
    with a.output.open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
