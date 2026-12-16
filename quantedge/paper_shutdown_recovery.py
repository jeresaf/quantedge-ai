"""Fixed paper shutdown and verified local recovery. No live execution or trials."""
import argparse
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal as D,Context,localcontext
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from . import fixed_paper_portfolio as paper,paper_risk_gateway as gate
from .portfolio import Portfolio,SYMBOLS
from .experiment_registry import canonical,digest
from .intelligence_portability import publish_file
from .point_in_time_fixture import AUTHORITY

CLASS="PHASE16_FIXED_SHUTDOWN_RECOVERY_ONLY"
CASES=("manual","daily","weekly","drawdown")
LIMIT=7

def require(ok,message):
    if not ok:raise ValueError(message)

def seal(body):return dict(body,sha256=digest(body))

def stressed(hour,btc,eth):
    f=paper.frame(hour)
    for symbol,mark in zip(SYMBOLS,(btc,eth),strict=True):
        f["markets"][symbol].update(dict.fromkeys(("open","high","low","close"),mark))
    return f

def agenda(case):
    require(type(case) is str and case in CASES,"fixed shutdown case required")
    base=paper.agenda("nominal")
    if case=="manual":return base
    if case=="daily":return base[:4]+(("daily-gap",stressed(3,"50","25")),)
    if case=="weekly":return base+(("weekly-gap",stressed(4,"1","1")),)
    return base+(("peak",stressed(4,"200","100")),("drawdown-gap",stressed(5,"1","1")))

@dataclass(frozen=True)
class ShutdownPolicy(gate.BoundPolicy):
    safety_case:str="manual"
    def __post_init__(self):
        super().__post_init__()
        require(type(self.safety_case) is str and self.safety_case in CASES,"fixed safety case required")
    def record(self):
        return dict(super().record(),schema="phase16-shutdown-v1",classification=CLASS,
                    safety_case=self.safety_case,shutdown_agenda_sha256=digest(agenda(self.safety_case)),
                    auto_resume=False,auto_liquidation=False)

def policy(source,head,case):
    e=gate.source(source,"nominal",head)
    if e["paper_gate"]!="ALLOW_FIXED_FIXTURE":raise PermissionError("source gate denied")
    return ShutdownPolicy(source_json=canonical(e),safety_case=case)

def checked(source,head,case,pin):
    p=policy(source,head,case)
    require(type(pin) is str and pin==digest(p.record()),"shutdown policy pin mismatch")
    return p

class ShutdownBook(paper.FixedBook):
    def __post_init__(self):
        super().__post_init__()
        self.shutdown_reason=None
    def apply(self,cmd,cid):
        require(self.shutdown_reason is None and self.cursor<len(agenda(self.policy.safety_case)),
                "terminal paper shutdown")
        if cid=="emergency-stop":
            require(canonical(cmd)==canonical({"type":"emergency_stop"}),"fixed emergency command required")
            result=Portfolio.apply(self,{"type":"suspend"},cid)["result"]
            self.shutdown_reason="OPERATOR_EMERGENCY_STOP"
        else:
            expected_id,expected_cmd=agenda(self.policy.safety_case)[self.cursor]
            require(cid==expected_id and canonical(cmd)==canonical(expected_cmd),"command outside shutdown agenda")
            if cmd["type"]=="allocate_fixture":
                trial=deepcopy(self);legs=[]
                for symbol in SYMBOLS:
                    intent={"type":"submit","symbol":symbol,"side":"BUY",
                            "quantity":cmd["quantities"][symbol],"limit":None}
                    result=Portfolio.apply(trial,intent,cid+"-"+symbol)["result"]
                    legs.append({"symbol":symbol,"result":result})
                require(all(x["result"]["status"]=="ACCEPTED" for x in legs),"fixed allocation unexpectedly denied")
                self.__dict__.update(trial.__dict__)
                result={"status":"ALLOCATION_ACCEPTED","legs":legs,"committed_legs":2}
            else:
                result=Portfolio.apply(self,cmd,cid)["result"]
                if self.suspended or self.weekly_blocked or self.daily_blocked:
                    self.shutdown_reason=("MAX_DRAWDOWN" if self.suspended else
                                          "WEEKLY_LOSS" if self.weekly_blocked else "DAILY_LOSS")
                    # Deliberately stricter than ordinary period rollover:
                    # latch permanent suspension and cancel all pending buys.
                    self.suspended=True;self.cancel_buys()
            self.cursor+=1
        with localcontext(Context(prec=60)):
            self.reconcile()
            return {"result":result,"state":self.snapshot()}
    def snapshot(self):
        return dict(super().snapshot(),classification=CLASS,shutdown_reason=self.shutdown_reason,
                    auto_resume=False,auto_liquidation=False)

class ShutdownJournal(gate.BoundJournal):
    policy_type=ShutdownPolicy
    book_type=ShutdownBook

def independent_accounting(book):
    """All fixed cases are buy-only: reconstruct costs, cash and basis from fills."""
    with localcontext(Context(prec=60)):
        cash=book.policy.initial;fees=D(0);qty=dict.fromkeys(SYMBOLS,D(0));basis=qty.copy()
        for f in book.fills:
            s=f["symbol"];q=D(f["quantity"]);price=D(f["price"]);fee=D(f["fee"])
            require(s in SYMBOLS and f["side"]=="BUY" and q>0 and price>0 and fee>=0,
                    "unexpected fixed fill")
            require(fee==book.policy.costs.fee(q*price),"fill fee mismatch")
            qty[s]+=q;basis[s]+=q*price+fee;cash-=q*price+fee;fees+=fee
        require(cash==book.cash and fees==book.fees and book.realized==0,"cash or fee mismatch")
        for s in SYMBOLS:
            require(qty[s]==book.positions[s].qty and basis[s]==book.positions[s].basis,
                    "position accounting mismatch")
            if s in book.orders:
                o=book.orders[s]
                require(qty[s]==o.quantity-o.remaining,"remaining quantity mismatch")
        require(cash+sum(basis.values())==book.policy.initial,"resource conservation mismatch")
        return {"cash":str(cash),"fees":str(fees),"positions":{s:{"quantity":str(qty[s]),"basis":str(basis[s])}
                for s in SYMBOLS},"simulated_fills":len(book.fills),"reconciled":True}

def report(j):
    with closing(j.connect()) as db,db:
        db.execute("BEGIN");book,head,seen=j._replay(db)
        audit=independent_accounting(book)
        state=next(reversed(seen.values()))[1]["state"] if seen else book.snapshot()
        if book.shutdown_reason:
            require(book.suspended and not any(book.active(s) and book.orders[s].side=="BUY" for s in SYMBOLS),
                    "shutdown did not cancel active buys")
        return seal({"classification":CLASS,"policy_sha256":digest(j.policy.record()),"head":head,
                     "events":len(seen),"state":state,"accounting":audit,"fills":book.fills,
                     "status":"HALTED" if book.shutdown_reason else "COMPLETE" if book.cursor==len(agenda(j.policy.safety_case))
                     else "RUNNING" if seen else "READY",
                     "source_evidence":json.loads(j.policy.source_json),"actual_capital_allocated":False,
                     "execution_authorized":False,**AUTHORITY})

def existing(path,p):return ShutdownJournal.read_existing(path,p)

def snapshot(path,source,head,case,pin):
    return report(existing(path,checked(source,head,case,pin)))

def create(path,source,head,case,pin):
    p=checked(source,head,case,pin);path=Path(path)
    with TemporaryDirectory(dir=path.parent,prefix=".qe-shutdown-") as directory:
        tmp=Path(directory)/"portfolio.db"
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        report(ShutdownJournal(tmp,p));publish_file(tmp,path)
    return snapshot(path,source,head,case,pin)

def advance(path,source,head,case,pin,expected_head,*,stop=False):
    require(type(stop) is bool,"boolean stop required")
    p=checked(source,head,case,pin);j=existing(path,p);before=report(j)
    if before["head"]!=expected_head or before["status"] in ("HALTED","COMPLETE"):
        raise PermissionError("stale or terminal shutdown journal")
    item=("emergency-stop",{"type":"emergency_stop"}) if stop else agenda(case)[before["state"]["fixture_cursor"]]
    j.read_only=False;j.apply_many([item],expected_head=expected_head)
    return snapshot(path,source,head,case,pin)

def drain(path,source,head,case,pin,limit=LIMIT):
    require(type(limit) is int and 1<=limit<=LIMIT,"bounded shutdown advance required")
    s=snapshot(path,source,head,case,pin)
    for _ in range(limit):
        if s["status"] in ("HALTED","COMPLETE"):break
        s=advance(path,source,head,case,pin,s["head"])
    return s

def recover(path,destination,source,head,case,pin,expected_head):
    """Verified SQLite backup to a new file, never overwrite or reset the latch."""
    p=checked(source,head,case,pin);j=existing(path,p);before=report(j)
    if before["head"]!=expected_head:raise PermissionError("recovery head mismatch")
    destination=Path(destination)
    with TemporaryDirectory(dir=destination.parent,prefix=".qe-recovery-") as directory:
        tmp=Path(directory)/"recovered.db"
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        with closing(j.connect()) as src,closing(sqlite3.connect(tmp)) as dst:
            src.backup(dst)
        restored=report(existing(tmp,p))
        require(restored==before,"recovery snapshot changed")
        # Fence a concurrent append during copy. A later append to the original
        # remains possible: this is a pinned recovery copy, not a failover.
        require(report(j)==before,"source advanced during recovery")
        publish_file(tmp,destination)
    result=snapshot(destination,source,head,case,pin)
    require(result==before,"published recovery mismatch")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for action in ("policy","create","show","drain","stop","recover"):
        a=sub.add_parser(action);a.add_argument("source",type=Path)
        a.add_argument("--source-head",required=True);a.add_argument("--case",required=True,choices=CASES)
        if action!="policy":
            a.add_argument("database",type=Path);a.add_argument("--pin",required=True)
        if action in ("stop","recover"):a.add_argument("--head",required=True)
        if action=="recover":a.add_argument("destination",type=Path)
        if action=="drain":a.add_argument("--limit",type=int,default=LIMIT)
    a=p.parse_args()
    if a.action=="policy":
        r=policy(a.source,a.source_head,a.case).record();r=seal(r)
    else:
        args=(a.database,a.source,a.source_head,a.case,a.pin)
        if a.action=="create":r=create(*args)
        elif a.action=="show":r=snapshot(*args)
        elif a.action=="drain":r=drain(*args,a.limit)
        elif a.action=="stop":r=advance(*args,a.head,stop=True)
        else:r=recover(a.database,a.destination,a.source,a.source_head,a.case,a.pin,a.head)
    print(canonical(r))

if __name__=="__main__":main()
