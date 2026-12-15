"""Fixed paper portfolio integration, not an economic research evaluation.

Reuse the existing portfolio engine and journal. No data ingestion, strategy
signal, external brokerage, actual capital, or admission.
"""
import argparse
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime,timedelta,timezone
from decimal import Decimal as D,Context,localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import os

from .portfolio import Portfolio,PortfolioPolicy,SYMBOLS
from .portfolio_journal import PortfolioJournal
from .paper_execution import text
from .experiment_registry import canonical,digest
from .intelligence_portability import publish_file
from .point_in_time_fixture import AUTHORITY
from .prospective_risk import policy as reference_policy

CLASS="PHASE16_FIXED_PAPER_PORTFOLIO_ONLY"
SCENARIOS=("nominal","aggregate_veto","concentration_veto")
START=datetime(2000,1,1,tzinfo=timezone.utc)

def require(ok,message):
    if not ok:raise ValueError(message)

def frame(hour,volume="1000"):
    def row(mark):return {"open":mark,"high":mark,"low":mark,"close":mark,"volume":volume}
    return {"type":"frame","interval":"1h","open_time":(START+timedelta(hours=hour)).isoformat(),
            "markets":{"BTCUSDT":row("100"),"ETHUSDT":row("50")}}

def agenda(scenario):
    require(type(scenario) is str and scenario in SCENARIOS,"fixed paper scenario required")
    quantities={"nominal":("5","8"),"aggregate_veto":("5","11"),
                "concentration_veto":("5","13")}[scenario]
    return (("frame0",frame(0)),
            ("allocation",{"type":"allocate_fixture","quantities":dict(zip(SYMBOLS,quantities))}),
            ("frame1",frame(1,"200")),("frame2",frame(2)),("frame3",frame(3)))

@dataclass(frozen=True)
class FixedPolicy(PortfolioPolicy):
    scenario:str="nominal"
    def __post_init__(self):
        super().__post_init__()
        require(self.scenario in SCENARIOS,"fixed paper scenario required")
        require(canonical(super().record())==canonical(PortfolioPolicy().record()),
                "fixed fixture policy required")
    def record(self):
        return dict(super().record(),schema="phase16-fixed-paper-v1",
                    classification=CLASS,scenario=self.scenario,
                    agenda_sha256=digest(agenda(self.scenario)),
                    reference_risk_sha256=reference_policy()["sha256"],
                    actual_capital_allocated=False,**AUTHORITY)

def policy(scenario):
    return FixedPolicy(scenario=scenario)

def reservations(book):
    with localcontext(Context(prec=60)):
        pending={};marked={};costs={}
        for s in SYMBOLS:
            p=book.positions[s]
            qty=book.orders[s].remaining if book.active(s) and book.orders[s].side=="BUY" else D(0)
            price=book.policy.costs.execution(p.mark,"BUY") if qty else D(0)
            pending[s]=qty*price
            costs[s]=book.policy.costs.fee(pending[s])
            marked[s]=p.qty*p.mark
        reserve=sum(pending.values())+sum(costs.values())
        exposure=sum(pending.values())+sum(marked.values())
        return {"pending_notional":{s:text(pending[s]) for s in SYMBOLS},
                "pending_cost":{s:text(costs[s]) for s in SYMBOLS},
                "marked_exposure":{s:text(marked[s]) for s in SYMBOLS},
                "cash_reserved":text(reserve),"unreserved_cash":text(book.cash-reserve),
                "projected_exposure":text(exposure),
                "aggregate_limit":text(book.policy.initial*book.policy.aggregate),
                "concentration_limit":text(book.policy.initial*book.policy.concentration),
                "pending_sale_proceeds_credited":False}

class FixedBook(Portfolio):
    def __post_init__(self):
        super().__post_init__()
        self.cursor=0
    def apply(self,cmd,cid):
        steps=agenda(self.policy.scenario)
        require(self.cursor<len(steps),"terminal fixture portfolio")
        expected_id,expected_cmd=steps[self.cursor]
        require(cid==expected_id and canonical(cmd)==canonical(expected_cmd),
                "command outside fixed paper agenda")
        if cmd["type"]=="allocate_fixture":
            # Assess both legs on a private copy. No partial allocation
            # survives a denial; the enclosing journal transaction commits once.
            trial=deepcopy(self);legs=[]
            for symbol in SYMBOLS:
                intent={"type":"submit","symbol":symbol,"side":"BUY",
                        "quantity":cmd["quantities"][symbol],"limit":None}
                result=Portfolio.apply(trial,intent,cid+"-"+symbol)["result"]
                legs.append({"symbol":symbol,"result":result})
            accepted=all(x["result"]["status"]=="ACCEPTED" for x in legs)
            if accepted:self.__dict__.update(trial.__dict__)
            result={"status":"ALLOCATION_ACCEPTED" if accepted else "ALLOCATION_VETOED",
                    "legs":legs,"atomic_all_or_none":True,
                    "committed_legs":len(legs) if accepted else 0}
        else:
            result=super().apply(cmd,cid)["result"]
        self.cursor+=1
        with localcontext(Context(prec=60)):
            self.reconcile()
            return {"result":result,"state":self.snapshot()}
    def snapshot(self):
        return dict(super().snapshot(),fixture_cursor=self.cursor,
                    reservations=reservations(self),classification=CLASS,
                    actual_capital_allocated=False,**AUTHORITY)

class FixedJournal(PortfolioJournal):
    policy_type=FixedPolicy
    book_type=FixedBook

def checked_policy(scenario,pin):
    p=policy(scenario)
    require(type(pin) is str and pin==digest(p.record()),"exact fixed policy pin required")
    return p

def create(path,scenario,pin):
    p=checked_policy(scenario,pin);path=Path(path)
    with TemporaryDirectory(dir=path.parent,prefix=".qe-portfolio-") as d:
        temp=Path(d)/"portfolio.db"
        fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        FixedJournal(temp,p).inspect()
        publish_file(temp,path)
    return snapshot(path,scenario,pin)

def existing(path,scenario,pin):
    p=checked_policy(scenario,pin);path=Path(path)
    require(path.is_file() and not path.is_symlink(),"existing fixture journal required")
    return FixedJournal.read_existing(path,p)

def snapshot(path,scenario,pin):
    j=existing(path,scenario,pin)
    r=j.inspect()
    return dict(r,classification=CLASS,scenario=scenario,policy_sha256=pin,
                status="COMPLETE" if r["events"]==len(agenda(scenario)) else "READY" if not r["events"] else "RUNNING",
                simulated_fills=len(r["fills"]),actual_capital_allocated=False,**AUTHORITY)

def advance(path,scenario,pin,head):
    j=existing(path,scenario,pin);before=j.inspect()
    if before["head"]!=head or before["events"]>=len(agenda(scenario)):
        raise PermissionError("stale or terminal fixture portfolio")
    # Reopen existing database in write mode without constructor/schema side
    # effects. The inherited atomic expected_head check fences contenders.
    j.read_only=False
    item=agenda(scenario)[before["events"]]
    j.apply_many([item],expected_head=head)
    return snapshot(path,scenario,pin)

def drain(path,scenario,pin,limit=5):
    require(type(limit) is int and 1<=limit<=5,"bounded fixture advance required")
    s=snapshot(path,scenario,pin)
    for _ in range(limit):
        if s["status"]=="COMPLETE":break
        s=advance(path,scenario,pin,s["head"])
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("policy");a.add_argument("scenario",choices=SCENARIOS)
    for action in ("create","show","advance","drain"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--scenario",required=True,choices=SCENARIOS);a.add_argument("--pin",required=True)
        if action=="advance":a.add_argument("--head",required=True)
        if action=="drain":a.add_argument("--limit",type=int,default=5)
    a=p.parse_args()
    if a.action=="policy":
        record=policy(a.scenario).record();r=dict(record,sha256=digest(record))
    elif a.action=="create":r=create(a.database,a.scenario,a.pin)
    elif a.action=="show":r=snapshot(a.database,a.scenario,a.pin)
    elif a.action=="advance":r=advance(a.database,a.scenario,a.pin,a.head)
    else:r=drain(a.database,a.scenario,a.pin,a.limit)
    print(canonical(r))

if __name__=="__main__":main()
