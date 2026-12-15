"""Pinned disposable PostgreSQL reservation adapter for trusted loopback mTLS supervisor."""
import os
import re
import subprocess
from .r9_recovery_witness import parse
from .d13_local_broker import request,DENIED
from quantedge.experiment_registry import canonical

UNCERTAIN={"status":"UNCERTAIN_NO_RETRY","external_calls":0,"actual_api_spend":0}
PRINCIPALS=("qe_broker_a","qe_broker_b")

class Authority:
    def __init__(self,port,principal,epoch,password):
        if (type(port) is not int or not 1<=port<=65535 or principal not in PRINCIPALS
                or type(epoch) is not int or not 1<=epoch<=9223372036854775807
                or type(password) is not str or not re.fullmatch("[0-9a-f]{64}",password)):
            raise ValueError("invalid fixed fixture authority")
        self.port=port;self.principal=principal;self.epoch=epoch
        self._password=password

    def dispatch(self,raw):
        row=parse(raw)
        if type(row) is not dict or row!=request(row.get("task")) or raw!=canonical(row).encode():
            raise PermissionError("fixed request required")
        task=row["task"]
        # Both epoch and task validated against bounded integer and exact task
        # enumeration; no user-selected SQL, role, host, database or credentials.
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LC_ALL":"C",
             "PGPASSWORD":self._password,"PGCONNECT_TIMEOUT":"3",
             "PGOPTIONS":"-c statement_timeout=3000"}
        try:
            result=subprocess.run(["psql","-X","-w","-h","127.0.0.1","-p",str(self.port),
                 "-U",self.principal,"-d","qe_money_fixture","-v","ON_ERROR_STOP=1",
                 "-v","VERBOSITY=verbose","-Atq"],
                 input=f"SELECT qe_money.reserve({self.epoch},'{task}');",
                 text=True,capture_output=True,timeout=5,env=env)
        except (OSError,subprocess.TimeoutExpired):
            return UNCERTAIN.copy()
        if result.returncode==0 and result.stdout.strip()=="RESERVED_FIXTURE_ONLY":
            return {"status":"RESERVED_FIXTURE_ONLY","task":task,"reserved_micros":15000,
                    "authority_epoch":self.epoch,"external_calls":0,"actual_api_spend":0}
        if result.returncode!=0 and re.search(r"ERROR:\s+42501:",result.stderr):
            return DENIED.copy()
        # Unknown commit status cannot be interpreted as a safe retry. No
        # inference follows any result, including an accepted reservation.
        return UNCERTAIN.copy()
