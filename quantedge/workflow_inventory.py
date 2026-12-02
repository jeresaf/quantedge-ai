"""Aggregate retained workflow log observations, not a statistical trial counter."""
import argparse
import json
from pathlib import Path
from .ledger_review import hash_id
from .research_program import catalog
from .experiment_registry import canonical,digest

KINDS=("historical_smoke","economic","rotation","funding_flow","predictive")
EXPECTED={"historical_smoke":10,"economic":32,"rotation":20,"funding_flow":17,"predictive":None}

def load(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>2*1024*1024: raise ValueError("bounded inventory required")
    return json.loads(p.read_bytes())

def summarize(data,programme):
    if type(data) is not dict or set(data)!={"schema","repository","repository_runs_listed","classification","historical_completeness","runs"} or data["schema"]!=1 or data["repository"]!="jeresaf/quantedge-ai" or data["classification"]!="HOSTED_LOG_OBSERVATIONS_ONLY" or data["historical_completeness"]!="INCOMPLETE":
        raise ValueError("invalid inventory")
    rows=data["runs"]
    if type(rows) is not list or type(data["repository_runs_listed"]) is not int or not 1<=len(rows)<=data["repository_runs_listed"]<=10000:
        raise ValueError("invalid run counts")
    seen=set();jobs=set();fingerprints={};by_kind={k:{"runs":0,"successful_runs":0,"failed_runs":0,"explicit_attempts":0,"reports":0,"unknown_attempt_reports":0} for k in KINDS}
    by_run={}
    for row in rows:
        if type(row) is not dict or set(row)!={"run","run_attempt","job","commit","kind","conclusion","reports"}:
            raise ValueError("invalid run record")
        rid,attempt,job=(row[k] for k in ("run","run_attempt","job"))
        key=(rid,attempt)
        if any(type(n) is not int or n<=0 for n in (rid,attempt,job)) or key in seen or job in jobs:
            raise ValueError("duplicate or invalid execution")
        seen.add(key);jobs.add(job)
        sha=row["commit"]
        if not isinstance(sha,str) or len(sha)!=40 or any(c not in "0123456789abcdef" for c in sha):
            raise ValueError("invalid commit")
        kind=row["kind"];status=row["conclusion"];reports=row["reports"]
        if kind not in KINDS or status not in ("success","failure") or type(reports) is not list:
            raise ValueError("invalid execution classification")
        stats=by_kind[kind];stats["runs"]+=1;stats["successful_runs" if status=="success" else "failed_runs"]+=1
        expected_symbols={"JOINT"} if kind=="rotation" else {"BTCUSDT","ETHUSDT"}
        symbols=set();hashes=set()
        for r in reports:
            if set(r)!=( {"symbol","attempts","report_sha256","campaign_id"} if kind=="historical_smoke" else {"symbol","attempts","report_sha256"}):
                raise ValueError("invalid report fields")
            s=r["symbol"];h=r["report_sha256"];n=r["attempts"]
            if s not in expected_symbols or s in symbols or not hash_id(h) or h in hashes:
                raise ValueError("invalid or duplicate report")
            if kind=="historical_smoke" and not hash_id(r["campaign_id"]): raise ValueError("missing campaign identity")
            if n!=EXPECTED[kind] or (n is not None and type(n) is not int):
                raise ValueError("unexpected explicit attempt count")
            sig=(kind,s,n,r.get("campaign_id"))
            if h in fingerprints and fingerprints[h]!=sig:
                raise ValueError("conflicting report identity")
            fingerprints[h]=sig;symbols.add(s);hashes.add(h)
            stats["reports"]+=1
            if n is None: stats["unknown_attempt_reports"]+=1
            else: stats["explicit_attempts"]+=n
        if status=="success" and symbols!=expected_symbols: raise ValueError("missing completed report")
        by_run.setdefault(rid,[]).append((row,hashes))
    # Match original economic study reports without counting their archive review as another execution.
    for study in programme["studies"]:
        matches=by_run.get(study["run"],[])
        if len(matches)!=1: raise ValueError("original study run missing or ambiguous")
        row,hs=matches[0]
        if row["kind"]!=study["study"] or row["commit"]!=study["commit"] or row["conclusion"]!="success" or hs!=set(study["report_sha256"]) or sum(r["attempts"] for r in row["reports"])!=study["attempts"]:
            raise ValueError("original study custody mismatch")
    econ=sum(by_kind[k]["explicit_attempts"] for k in ("economic","rotation","funding_flow"))
    known=sum(s["attempts"] for s in programme["studies"])
    out={"classification":"LOG_RECONCILIATION_LOWER_BOUND","repository_runs_listed":data["repository_runs_listed"],
         "research_runs_reviewed":len(rows),"by_kind":by_kind,
         "explicit_logged_evaluation_executions":sum(s["explicit_attempts"] for s in by_kind.values()),
         "economic_execution_count":econ,"original_verified_economic_evaluations":known,
         "additional_economic_executions":econ-known,
         "distinct_report_fingerprints":len(fingerprints),
         "failed_runs_unresolved_attempt_counts":sum(s["failed_runs"] for s in by_kind.values()),
         "predictive_reports_without_explicit_count":by_kind["predictive"]["unknown_attempt_reports"],
         "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
         "new_attempts_authorized":0,"holdout_release_authorized":False,"promotion":"BLOCKED",
         "inventory_sha256":digest(data)}
    return dict(out,sha256=digest(out))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inventory",type=Path,default=Path("evidence/workflow-inventory-v1.json"))
    p.add_argument("--catalogue",type=Path,default=Path("evidence/research-program-v1.json"))
    a=p.parse_args();print(canonical(summarize(load(a.inventory),catalog(a.catalogue))))
if __name__=="__main__":main()
