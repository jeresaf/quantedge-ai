"""Phase 17C-E verified startup read models; no HTTP or write authority."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
from . import phase15_report as research,phase16_report as paper
from . import agent_queue as q,agent_collaboration as c
from .intelligence_checkpoint import connect
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY

def require(ok,message):
    if not ok:raise ValueError(message)

def paper_packet(root,pin):
    # Read the packet once and compare the exact bytes to a caller-supplied
    # pin and the complete journal reconstruction before projecting it.
    root=Path(root);path=root/"packet.json"
    require(root.is_dir() and not root.is_symlink() and path.is_file()
            and not path.is_symlink() and path.stat().st_size<=paper.MAX_PACKET,"bounded paper packet required")
    with path.open("rb") as f:raw=f.read(paper.MAX_PACKET+1)
    require(0<len(raw)<=paper.MAX_PACKET and hashlib.sha256(raw).hexdigest()==pin,"paper pin mismatch")
    row=json.loads(raw)
    require(raw==(canonical(row)+"\n").encode(),"noncanonical paper packet")
    require(canonical(row)==canonical(paper.inspect(root,row["source_heads"])),"paper reconstruction mismatch")
    return row

def agent_view(root,packet):
    output=[]
    for scenario in paper.SOURCES:
        path=paper.journal(root,"source-"+scenario)
        with closing(connect(path,read_only=True)) as db,db:
            db.execute("PRAGMA query_only=ON");db.execute("BEGIN");q.check(db)
            _,state=q.read_task(db,"paper-gate")
            records,messages,acks,_=c.mailbox(db);reviews=c.verified_reviews(db,records)
            review=reviews["paper-gate"]
            evidence=packet["sources"][scenario]
            require(state["head"]==packet["source_heads"][scenario]==evidence["source_head"]
                    and review["sha256"]==evidence["review_sha256"],"agent source linkage mismatch")
            rows=[r for r in records if r["task"]=="paper-gate"]
            output.append({"scenario":scenario,"status":state["status"],"head":state["head"],
                 "review":review["decision"],"gate":evidence["paper_gate"],
                 "roles":[{"role":r["role"],"route_status":r["route_status"],"evidence_sha256":r["sha256"]}
                          for r in rows],
                 "message_count":sum(m["task"]=="paper-gate" for m in messages.values()),
                 "acknowledged_count":sum(k in messages and messages[k]["task"]=="paper-gate" for k in acks),
                 "messages":[{"sender":m["sender"],"recipient":m["recipient"],
                              "status":m["route_status"],"sha256":m["sha256"],
                              "acknowledged":k in acks}
                             for k,m in sorted(messages.items()) if m["task"]=="paper-gate"]})
    return output

def research_view(path,pin):
    raw,row=research.read(path)
    require(hashlib.sha256(raw).hexdigest()==pin,"research pin mismatch")
    require(canonical(row)==canonical(research.qualification()),"research reconstruction mismatch")
    research.authority(row)
    components=row["components"];features=components["point_in_time"];temporal=components["temporal"]
    return {"packet_sha256":row["sha256"],"file_sha256":pin,"status":row["status"],
            "observations":len(features["observations"]),"features":features["feature_count"],
            "prefix_checks":features["prefix_checks"],"folds":temporal["fold_count"],
            "linked_notices":len(row["linked_notice_checks"]),"missing_references":row["protocol_review"]["missing_references"],
            "historical_completeness":row["protocol_review"]["historical_completeness"],
            "scope_conflict":row["scope_conflict"],"outstanding":row["outstanding"],
            "guards":row["guards"],"economic_evaluations":row["economic_evaluations"]}

def portfolio_view(packet):
    b=packet["bound_portfolio"];s=b["state"]
    return {"state":{k:s[k] for k in ("cash","equity","aggregate_exposure","fees_paid","positions","orders","reservations")},
            "lifecycle":b["lifecycle"],"fills":b["fills"],"head":b["head"],
            "recoveries":[{"case":case,"reason":r["original"]["state"]["shutdown_reason"],
                           "status":r["original"]["status"],"reconciled":r["original"]["accounting"]["reconciled"],
                           "restored_equal":r["equal"],"head":r["original"]["head"]}
                          for case,r in sorted(packet["recoveries"].items())]}

def load(root,pin,research_path,research_pin):
    packet=paper_packet(root,pin)
    research.authority(packet)
    return {"classification":"PHASE17_LOCAL_READ_ONLY_CONTROL_CENTRE","snapshot_status":"VERIFIED_AT_STARTUP",
            "packet_sha256":packet["sha256"],"file_sha256":pin,"overview":packet["overview"],
            "intelligence":agent_view(root,packet),"research":research_view(research_path,research_pin),
            "portfolio":portfolio_view(packet),**AUTHORITY}
