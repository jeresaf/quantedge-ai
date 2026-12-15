"""Phase 15A-B: fabricated point-in-time data and causal feature infrastructure.

Fixed relative-clock observations, not prices, market records, signals, or
economic evaluations. No acquisition, real dataset reader, or research grant.
"""
import argparse
from pathlib import Path
import json
from .experiment_registry import canonical,digest

CLASS="FABRICATED_POINT_IN_TIME_FEATURES_ONLY"
SERIES=("fixture-a","fixture-b")
HOURS=12
DECISIONS=tuple(range(1,HOURS+2))
WINDOWS=(2,4)
AUTHORITY={"real_data_acquired":False,"holdout_accessed":False,"model_calls":0,
           "actual_api_spend":0,"economic_evaluations":0,"new_attempts_authorized":0,
           "real_orders":0,"research_admission":False,"production_admission":False,
           "release_authorized":False,"promotion":"BLOCKED"}
FIELDS={"series","open_hour","close_hour","observed_hour","revision","value","previous_sha256"}

def seal(body):
    return dict(body,sha256=digest(body))

def require(ok,message):
    if not ok:raise ValueError(message)

def integer(v,low,high):
    require(type(v) is int and low<=v<=high,"bounded relative fixture integer required")

def policy():
    return seal({"classification":CLASS,"schema":1,"series":list(SERIES),"hours":HOURS,
                 "decision_hours":list(DECISIONS),"windows":list(WINDOWS),
                 "availability":"OBSERVED_FIXTURE_HOUR_NOT_THEORETICAL_CLOSE",
                 "revision":"LATEST_OBSERVED_AS_OF_DECISION",
                 "gap":"NULL_FEATURE_NO_IMPUTATION","actual_availability_verified":False,**AUTHORITY})

def fixture():
    rows=[]
    for s,series in enumerate(SERIES):
        for hour in range(HOURS):
            body={"series":series,"open_hour":hour,"close_hour":hour+1,
                  "observed_hour":hour+1+(2 if hour==4 else 0),"revision":1,
                  "value":10+s*10+hour,"previous_sha256":None}
            r=seal(body);rows.append(r)
            if hour==2:
                rows.append(seal(dict(body,observed_hour=8,revision=2,value=body["value"]+5,
                                      previous_sha256=r["sha256"])))
    return sorted(rows,key=lambda r:(r["observed_hour"],r["series"],r["open_hour"],r["revision"]))

def validate(rows):
    require(type(rows) is list and len(rows)<=HOURS*len(SERIES)*2,"bounded fixture inventory required")
    prior={};last=None
    for row in rows:
        require(type(row) is dict and set(row)==FIELDS|{"sha256"},"unexpected observation fields")
        require(type(row["series"]) is str and row["series"] in SERIES,"fixture series required")
        integer(row["open_hour"],0,HOURS-1);integer(row["close_hour"],1,HOURS)
        integer(row["observed_hour"],1,HOURS+1);integer(row["revision"],1,2)
        integer(row["value"],0,100)
        require(row["close_hour"]==row["open_hour"]+1 and row["observed_hour"]>=row["close_hour"],
                "premature observation or invalid interval")
        require(row["sha256"]==digest({k:v for k,v in row.items() if k!="sha256"}),"observation digest mismatch")
        order=(row["observed_hour"],row["series"],row["open_hour"],row["revision"])
        require(last is None or order>last,"duplicate or unordered arrival")
        last=order;key=(row["series"],row["open_hour"]);p=prior.get(key)
        if p is None:
            require(row["revision"]==1 and row["previous_sha256"] is None,"missing original revision")
        else:
            require(row["revision"]==p["revision"]+1 and row["observed_hour"]>p["observed_hour"]
                    and row["previous_sha256"]==p["sha256"],"broken revision lineage")
        prior[key]=row
    return rows

def manifest(rows):
    validate(rows)
    return seal({"classification":CLASS,"policy_sha256":policy()["sha256"],
                 "rows":len(rows),"observations_sha256":digest(rows),
                 "source":"BUILTIN_RELATIVE_CLOCK_FIXTURE_V1"})

def pinned(rows,pin):
    actual=manifest(rows)
    expected=manifest(fixture())
    require(type(pin) is str and pin==expected["sha256"] and canonical(actual)==canonical(expected),
            "independently pinned fixed fixture manifest required")
    return actual

def as_of(rows,decision):
    integer(decision,1,HOURS+1)
    validate(rows)
    selected={}
    for r in rows:
        if r["observed_hour"]>decision:break
        selected[(r["series"],r["open_hour"])]=r
    return selected

def feature_row(selected,series,decision,window):
    require(series in SERIES and type(window) is int and window in WINDOWS,"unknown fixture feature")
    integer(decision,1,HOURS+1)
    # At hour t only completed periods [t-window,t) are eligible. The fixture
    # ends at HOURS; the final decision intentionally has a missing new period.
    needed=list(range(decision-window,decision))
    observations=[selected.get((series,h)) for h in needed]
    status="AVAILABLE"
    if needed[0]<0:status="WARMUP"
    elif any(r is None for r in observations):status="MISSING_OBSERVATION"
    if any(r is not None and (r["observed_hour"]>decision or r["close_hour"]>decision) for r in observations):
        raise ValueError("future observation in feature")
    body={"classification":CLASS,"series":series,"decision_hour":decision,"window":window,
          "status":status,"input_hours":needed,
          "inputs":[None if r is None else {"sha256":r["sha256"],"revision":r["revision"],
                     "observed_hour":r["observed_hour"]} for r in observations],
          "mean":None if status!="AVAILABLE" else {"numerator":sum(r["value"] for r in observations),
                                                     "denominator":window},
          "execution_authorized":False}
    return seal(body)

def project(rows,decision):
    selected=as_of(rows,decision)
    return [feature_row(selected,s,decision,w) for s in SERIES for w in WINDOWS]

def report():
    rows=fixture();m=manifest(rows);pinned(rows,m["sha256"])
    features=[f for t in DECISIONS for f in project(rows,t)]
    # Prefix invariance: later arrivals, including revisions, cannot change
    # a previously available feature. No fitting, labels, or economic metrics.
    for t in DECISIONS:
        prefix=[r for r in rows if r["observed_hour"]<=t]
        require(project(prefix,t)==project(rows,t),"future-data dependence detected")
    body={"classification":CLASS,"manifest":m,"policy":policy(),
          "observations":rows,"features":features,"feature_count":len(features),
          "available_count":sum(f["status"]=="AVAILABLE" for f in features),
          "warmup_count":sum(f["status"]=="WARMUP" for f in features),
          "missing_count":sum(f["status"]=="MISSING_OBSERVATION" for f in features),
          "prefix_checks":len(DECISIONS),"labels_computed":False,**AUTHORITY}
    return seal(body)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path)
    a=p.parse_args();raw=canonical(report())+"\n"
    if a.output:
        with a.output.open("x",encoding="utf-8") as f:f.write(raw)
    else:print(raw,end="")

if __name__=="__main__":main()
