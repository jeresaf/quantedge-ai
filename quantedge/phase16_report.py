"""Phase 16G: retained fixture journals and read-only control-centre evidence.

The packet is pinned externally and verified against retained local journals.
No actual capital, economic research, model provider, or external execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
from . import fixed_paper_portfolio as paper,paper_risk_gateway as gate
from . import paper_shutdown_recovery as shutdown,agent_queue as q
from . import agent_memory as memory,agent_collaboration as collab
from . import phase15_report as prior
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY

CLASS="PHASE16_CONSOLIDATED_PAPER_EVIDENCE_ONLY"
SOURCES=("nominal","risk_veto")
REASONS=dict(zip(shutdown.CASES,("OPERATOR_EMERGENCY_STOP","DAILY_LOSS","WEEKLY_LOSS","MAX_DRAWDOWN")))
MAX_PACKET=2*1024*1024

def require(ok,message):
    if not ok:raise ValueError(message)

def seal(body):return dict(body,sha256=digest(body))

def journal(root,name):
    path=Path(root)/(name+".db")
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=16*1024*1024,
            "missing or unsafe retained journal: "+name)
    return path

def source_create(path,scenario):
    q.create(path)
    q.submit(path,gate.TASK,scenario,routing_policy="split-v1")
    state=q.run_parallel(path,10,2)["queue"]["tasks"][0]
    memory.refresh(path);collab.refresh(path)
    collab.review(path,gate.TASK,state["head"],"DESIGN_COMPLETE_ONLY")
    return state["head"]

def inspect(root,heads):
    root=Path(root)
    require(root.is_dir() and not root.is_symlink(),"retained evidence directory required")
    require(type(heads) is dict and set(heads)==set(SOURCES),"exact source head inventory required")
    sources={name:gate.source(journal(root,"source-"+name),name,heads[name]) for name in SOURCES}
    require(sources["nominal"]["paper_gate"]=="ALLOW_FIXED_FIXTURE"
            and sources["risk_veto"]["paper_gate"]=="DENY","source disposition mismatch")
    require(not (root/"denied-portfolio.db").exists() and not (root/"denied-portfolio.db").is_symlink(),
            "vetoed destination exists")
    allocations={}
    for name in paper.SCENARIOS:
        pin=digest(paper.policy(name).record())
        r=paper.snapshot(journal(root,"allocation-"+name),name,pin)
        prior.authority(r)
        require(r["status"]=="COMPLETE" and r["simulated_fills"]==(4 if name=="nominal" else 0),
                "allocation outcome mismatch")
        require(name=="nominal" or not r["state"]["orders"],"veto committed allocation")
        allocations[name]=r
    source=journal(root,"source-nominal");head=heads["nominal"]
    bound=gate.snapshot(journal(root,"bound"),source,"nominal",head,
                        digest(gate.policy_record(sources["nominal"])))
    prior.authority(bound)
    require(bound["status"]=="COMPLETE" and bound["source_evidence"]==sources["nominal"]
            and bound["simulated_fills"]==4 and len(bound["lifecycle"])==6,
            "bound lifecycle mismatch")
    # The same fixed paper agenda should yield identical financial state
    # irrespective of its source-bound journal policy fingerprint.
    require(bound["state"]==allocations["nominal"]["state"]
            and bound["fills"]==allocations["nominal"]["fills"],"nominal portfolio parity mismatch")
    recoveries={}
    for case in shutdown.CASES:
        pin=digest(shutdown.policy(source,head,case).record())
        original=shutdown.snapshot(journal(root,"shutdown-"+case),source,head,case,pin)
        restored=shutdown.snapshot(journal(root,"restored-"+case),source,head,case,pin)
        prior.authority(original);prior.authority(restored)
        require(original==restored and original["status"]=="HALTED"
                and original["state"]["shutdown_reason"]==REASONS[case]
                and original["state"]["suspended"] is True
                and original["accounting"]["reconciled"] is True
                and original["source_evidence"]==sources["nominal"],
                "shutdown or recovery mismatch: "+case)
        require(original["accounting"]["simulated_fills"]==(2 if case in ("manual","daily") else 4),
                "shutdown fill count mismatch")
        recoveries[case]={"original":original,"restored_sha256":restored["sha256"],"equal":True}
    overview={"classification":"CONTROL_CENTRE_FIXTURE_SUMMARY_ONLY",
              "allocation_scenarios":3,"allocation_vetoes":2,"source_review_vetoes":1,
              "nominal_simulated_fills":bound["simulated_fills"],
              "nominal_order_transitions":len(bound["lifecycle"]),
              "shutdown_cases":len(recoveries),"verified_recovery_copies":len(recoveries),
              "shutdown_reasons":REASONS,
              "actual_capital_allocated":False,"execution_authorized":False,**AUTHORITY}
    return seal({"schema":1,"classification":CLASS,"status":"PASS_FIXED_PAPER_EVIDENCE_ONLY",
                 "source_heads":heads,"sources":sources,"allocations":allocations,
                 "bound_portfolio":bound,"recoveries":recoveries,"overview":overview,
                 "actual_capital_allocated":False,"execution_authorized":False,
                 "auto_resume":False,"auto_liquidation":False,**AUTHORITY})

def create(root):
    root=Path(root)
    # Exclusive directory; a failed build may leave partial evidence, never a
    # valid packet. No existing directory is overwritten or reused.
    root.mkdir(mode=0o700)
    heads={name:source_create(root/("source-"+name+".db"),name) for name in SOURCES}
    for name in paper.SCENARIOS:
        path=root/("allocation-"+name+".db");pin=digest(paper.policy(name).record())
        paper.create(path,name,pin);paper.drain(path,name,pin)
    source=root/"source-nominal.db";head=heads["nominal"]
    evidence=gate.source(source,"nominal",head)
    pin=digest(gate.policy_record(evidence));bound=root/"bound.db"
    gate.create(bound,source,"nominal",head,pin)
    gate.drain(bound,source,"nominal",head,pin)
    denied=root/"denied-portfolio.db"
    try:gate.create(denied,root/"source-risk_veto.db","risk_veto",heads["risk_veto"],"0"*64)
    except PermissionError:pass
    else:raise RuntimeError("veto did not deny allocation")
    for case in shutdown.CASES:
        path=root/("shutdown-"+case+".db")
        pin=digest(shutdown.policy(source,head,case).record())
        args=(path,source,head,case,pin)
        shutdown.create(*args)
        if case=="manual":
            partial=shutdown.drain(*args,limit=4)
            final=shutdown.advance(*args,partial["head"],stop=True)
        else:final=shutdown.drain(*args)
        shutdown.recover(path,root/("restored-"+case+".db"),source,head,case,pin,final["head"])
    packet=inspect(root,heads)
    raw=(canonical(packet)+"\n").encode()
    require(len(raw)<=MAX_PACKET,"packet too large")
    with (root/"packet.json").open("xb") as f:f.write(raw)
    return packet

def verify(root,pin):
    root=Path(root);path=root/"packet.json"
    require(root.is_dir() and not root.is_symlink() and path.is_file() and not path.is_symlink()
            and path.stat().st_size<=MAX_PACKET,"bounded retained packet required")
    with path.open("rb") as f:raw=f.read(MAX_PACKET+1)
    require(0<len(raw)<=MAX_PACKET and type(pin) is str and hashlib.sha256(raw).hexdigest()==pin,
            "packet file pin mismatch")
    row=json.loads(raw)
    require(raw==(canonical(row)+"\n").encode(),"noncanonical packet")
    require(row.get("sha256")==digest({k:v for k,v in row.items() if k!="sha256"}),"packet digest mismatch")
    require(canonical(row)==canonical(inspect(root,row["source_heads"])),"retained evidence mismatch")
    return seal({"classification":CLASS,"status":"VERIFIED_RETAINED_PAPER_EVIDENCE_ONLY",
                 "file_sha256":pin,"packet_sha256":row["sha256"],"overview":row["overview"],**AUTHORITY})

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("create");a.add_argument("directory",type=Path)
    a=sub.add_parser("verify");a.add_argument("directory",type=Path);a.add_argument("--sha256",required=True)
    a=p.parse_args()
    result=create(a.directory) if a.action=="create" else verify(a.directory,a.sha256)
    print(canonical(result["overview"] if a.action=="create" else result))

if __name__=="__main__":main()
