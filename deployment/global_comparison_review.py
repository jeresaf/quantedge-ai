"""Offline structural aggregation of the fixed draft's approximate p-values.

No raw market data, inference execution, economic evaluation or admission.
Outer labels and input digests are not authenticated by this reviewer.
"""
import argparse
from datetime import datetime,timedelta
from math import isfinite
import json
from pathlib import Path
from quantedge.experiment_registry import digest
from quantedge.ledger_review import hash_id
from quantedge.paired_inference import holm_exact
from quantedge.admission import protect_dates
from deployment.protocol_review import inspect,load

MAX_BYTES=1024*1024
REPORT_FIELDS=("classification","null","baseline","family","family_size","observations",
               "start","end","blocks","draws","seed","comparisons","input_sha256",
               "historical_trial_family_complete","confirmatory_inference","promotion","report_sha256")
ROW_FIELDS=("candidate","block","mean_paired_return","exceedances","raw_p_approx","holm_p_approx")

def fields(value,keys):
    if type(value) is not dict or set(value)!=set(keys):raise ValueError("unexpected comparison fields")

def clock(s):
    if type(s) is not str:raise ValueError("invalid observation clock")
    t=datetime.fromisoformat(s)
    if t.utcoffset()!=timedelta(0) or t.minute or t.second or t.microsecond:
        raise ValueError("UTC hourly clock required")
    return t

def aggregate(protocol,records):
    draft=inspect(protocol)
    if type(records) is not list or len(records)!=12:raise ValueError("complete comparison report family required")
    expected={(a,c["name"],b) for a in protocol["assets"] for c in protocol["cost_scenarios"] for b in protocol["benchmarks"]}
    plan=protocol["analysis_plan"];blocks=plan["block_hours"];draws=plan["draws"];den=draws+1
    counts={};rows={};seen=set();axis=None;candidate=None
    for record in records:
        fields(record,("asset","cost","benchmark","report"))
        key=tuple(record[k] for k in ("asset","cost","benchmark"))
        if any(type(k) is not str for k in key) or key not in expected or key in seen:
            raise ValueError("duplicate or unexpected family member")
        seen.add(key)
        report=record["report"];fields(report,REPORT_FIELDS)
        h=report["report_sha256"]
        if not hash_id(h) or digest({k:v for k,v in report.items() if k!="report_sha256"})!=h:
            raise ValueError("report digest mismatch")
        if (report["classification"]!="EXPLORATORY_BOOTSTRAP_APPROXIMATION_ONLY" or
            report["null"]!="mean candidate-minus-baseline net periodic return <= 0" or
            report["promotion"]!="BLOCKED" or report["historical_trial_family_complete"] is not False or
            report["confirmatory_inference"] is not False or report["baseline"]!=key[2] or
            report["blocks"]!=blocks or type(report["draws"]) is not int or report["draws"]!=draws or
            type(report["seed"]) is not int or report["seed"]!=plan["seed"] or
            type(report["family_size"]) is not int or report["family_size"]!=len(blocks) or
            not hash_id(report["input_sha256"])):
            raise ValueError("report policy mismatch")
        family=report["family"]
        if type(family) is not list or len(family)!=1 or type(family[0]) is not str or not 1<=len(family[0])<=80 or family[0] in protocol["benchmarks"]:
            raise ValueError("one fixed candidate required")
        if candidate is None:candidate=family[0]
        if candidate!=family[0] or (protocol["candidate"]["identity"] is not None and candidate!=protocol["candidate"]["identity"]):
            raise ValueError("candidate identity mismatch")
        n=report["observations"];start,end=clock(report["start"]),clock(report["end"])
        if type(n) is not int or not 672<=n<=50000 or end-start!=timedelta(hours=n-1):
            raise ValueError("invalid observation axis")
        protect_dates(start.date(),end.date())
        ev=protocol["data"]["evaluation"]
        if ev is not None and (start.date().isoformat()!=ev[0] or end.date().isoformat()!=ev[1] or start.hour!=0 or end.hour!=23):
            raise ValueError("evaluation scope mismatch")
        if axis is None:axis=(n,start,end)
        if axis!=(n,start,end):raise ValueError("observation axis mismatch")
        comparisons=report["comparisons"]
        if type(comparisons) is not list or len(comparisons)!=len(blocks):raise ValueError("missing comparisons")
        local={};local_rows={}
        for row in comparisons:
            fields(row,ROW_FIELDS)
            b=row["block"];x=row["exceedances"];mean=row["mean_paired_return"]
            if row["candidate"]!=candidate or type(b) is not int or b not in blocks or b in local:
                raise ValueError("duplicate or unexpected block")
            if type(x) is not int or not 0<=x<=draws or type(mean) not in (int,float) or not isfinite(mean) or not -2<=mean<=2:
                raise ValueError("invalid comparison statistic")
            if type(row["raw_p_approx"]) not in (int,float) or row["raw_p_approx"]!=(x+1)/den:
                raise ValueError("raw probability mismatch")
            local[b]=x+1;local_rows[b]=row
            label=(*key,b);counts[label]=x+1
            rows[label]={"asset":key[0],"cost":key[1],"benchmark":key[2],"block":b,
                         "mean_paired_return":mean,"raw_numerator":x+1,"report_sha256":h,
                         "input_sha256":report["input_sha256"]}
        for b,v in holm_exact(local,den).items():
            if type(local_rows[b]["holm_p_approx"]) not in (int,float) or local_rows[b]["holm_p_approx"]!=v/den:
                raise ValueError("local correction mismatch")
    if seen!=expected or len(counts)!=draft["proposed_comparison_slots"]:raise ValueError("incomplete global family")
    for label,v in holm_exact(counts,den).items():rows[label]["global_holm_numerator"]=v
    result={"classification":"GLOBAL_EXPLORATORY_CORRECTION_REVIEW_ONLY",
            "protocol_sha256":draft["protocol_sha256"],"candidate":candidate,"denominator":den,
            "family_size":len(rows),"comparisons":[rows[k] for k in sorted(rows)],
            "observations":axis[0],"start":axis[1].isoformat(),"end":axis[2].isoformat(),
            "source_authenticity":"UNVERIFIED","historical_completeness":"INCOMPLETE",
            "confirmatory_inference":False,"new_attempts_authorized":0,
            "holdout_release_authorized":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("protocol",type=Path);p.add_argument("reports",type=Path)
    a=p.parse_args()
    if a.reports.is_symlink() or not a.reports.is_file() or a.reports.stat().st_size>MAX_BYTES:
        raise ValueError("bounded report collection required")
    raw=a.reports.read_bytes()
    if len(raw)>MAX_BYTES:raise ValueError("report size limit")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("duplicate JSON key")
            result[k]=v
        return result
    print(json.dumps(aggregate(load(a.protocol),json.loads(raw,object_pairs_hook=unique)),sort_keys=True))
if __name__=="__main__":main()
