"""Phase 20 admission evidence register. Evidence collection never grants authority."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY
from deployment.d13_admission_review import GATES
from deployment.r10_consolidated_review import BLOCKERS
from .phase19_security import ACTIONS
from deployment.d13_research_handoff import REFERENCES

BASELINE="1f545369a059ee26a592ff2460babebba01578f1"
CLASS="PHASE20_ADMISSION_WORK_REGISTER_ONLY"
DEPENDENCIES=((),(),("D1","D2"),(),(),("D1","D2","D3","D5"),("D2",),("D7",),tuple("D"+str(i) for i in range(1,9)))
STATES=("BLOCKED","EVIDENCE_COLLECTED","READY_FOR_INDEPENDENT_REVIEW")
def require(ok,message):
    if not ok:raise ValueError(message)
def seal(body):return dict(body,sha256=digest(body))
def candidate(commit):
    require(type(commit) is str and re.fullmatch("[0-9a-f]{40}",commit) is not None and commit!="0"*40,"exact candidate required")
    return commit
def register(commit):
    candidate(commit)
    require(tuple(GATES)==BLOCKERS and len(ACTIONS)==len(DEPENDENCIES)==9,"gate definition drift")
    rows={}
    for i,(name,action,deps) in enumerate(zip(BLOCKERS,ACTIONS,DEPENDENCIES,strict=True),1):
        rows["D"+str(i)]={"gate":name,"review_role":GATES[name],"required_evidence":action,
                          "dependencies":list(deps),"engineering_status":"BLOCKED",
                          "closure_established":False,"evidence":[]}
    return seal({"schema":1,"classification":CLASS,"baseline_commit":BASELINE,"candidate_commit":commit,
                 "gates":rows,"missing_protocol_references":list(REFERENCES),
                 "closed_gates":0,"independent_release":"NOT_ESTABLISHED",**AUTHORITY})
def validate(row):
    require(type(row) is dict and row.get("sha256")==digest({k:v for k,v in row.items() if k!="sha256"}),"register seal mismatch")
    expected=register(row["candidate_commit"])
    require(set(row)==set(expected),"register fields changed")
    for gate,r in row["gates"].items():
        require(gate in expected["gates"],"unknown gate")
        require(r["engineering_status"] in STATES and type(r["evidence"]) is list and len(r["evidence"])<=64,"invalid progress")
        require(r["engineering_status"]==("EVIDENCE_COLLECTED" if r["evidence"] else "BLOCKED"),"unverified review readiness")
        seen=set()
        for e in r["evidence"]:
            require(type(e) is dict and set(e)=={"kind","file_sha256","bytes"} and
                    type(e["kind"]) is str and re.fullmatch("[A-Z0-9_]{1,64}",e["kind"]) and
                    type(e["file_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",e["file_sha256"]) and
                    type(e["bytes"]) is int and 0<e["bytes"]<=32*1024*1024 and e["kind"] not in seen,"invalid evidence receipt")
            seen.add(e["kind"])
        expected["gates"][gate].update(engineering_status=r["engineering_status"],evidence=r["evidence"])
    expected=seal({k:v for k,v in expected.items() if k!="sha256"})
    require(canonical(row)==canonical(expected),"admission boundary changed")
    return row
def read(path,pin):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=1024*1024,"bounded register required")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==pin,"register pin mismatch")
    row=json.loads(raw)
    require(raw==(canonical(row)+"\n").encode(),"noncanonical register")
    return validate(row)
def collect(row,gate,kind,path,pin):
    validate(row)
    require(gate in row["gates"],"unknown gate")
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=32*1024*1024,"bounded evidence required")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==pin,"evidence pin mismatch")
    result=json.loads(canonical(row));r=result["gates"][gate]
    require(not any(e["kind"]==kind for e in r["evidence"]),"receipt already exists; no overwrite")
    r["evidence"].append({"kind":kind,"file_sha256":pin,"bytes":len(raw)})
    r["engineering_status"]="EVIDENCE_COLLECTED"
    return validate(seal({k:v for k,v in result.items() if k!="sha256"}))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("create");a.add_argument("--commit",required=True);a.add_argument("--output",type=Path,required=True)
    a=sub.add_parser("collect");a.add_argument("register",type=Path);a.add_argument("--register-pin",required=True)
    a.add_argument("--gate",required=True);a.add_argument("--kind",required=True);a.add_argument("--evidence",type=Path,required=True)
    a.add_argument("--evidence-pin",required=True);a.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    r=register(a.commit) if a.action=="create" else collect(read(a.register,a.register_pin),a.gate,a.kind,a.evidence,a.evidence_pin)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({"classification":CLASS,"candidate_commit":r["candidate_commit"],"closed_gates":0,
                     "evidence_collected":sum(len(x["evidence"]) for x in r["gates"].values()),"promotion":"BLOCKED"}))
if __name__=="__main__":main()
