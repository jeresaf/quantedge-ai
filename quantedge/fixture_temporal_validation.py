"""Temporal sample metadata and purged walk-forward design checks.

No training, returns, actual dates, p-values, model fit, or evaluation.
"""
from .experiment_registry import digest,canonical
from .point_in_time_fixture import AUTHORITY
from .validation import folds
from .prospective_execution import contract

SERIES=("fixture-a","fixture-b")
COUNT=48
TRAIN=12
TEST=6
EMBARGO=2
LOOKBACK=4
HORIZON=3

def seal(body):return dict(body,sha256=digest(body))

def require(ok,message):
    if not ok:raise ValueError(message)

def policy():
    return seal({"classification":"ABSTRACT_PURGED_WALK_FORWARD_ONLY",
                 "reference_contract_sha256":contract()["sha256"],"sample_count_per_series":COUNT,
                 "train":TRAIN,"test":TEST,"embargo":EMBARGO,"lookback":LOOKBACK,"label_horizon":HORIZON,
                 "partition":"COMMON_RELATIVE_DECISION_GRID",
                 "purge":"TRAIN_LABEL_OBSERVED_BY_FIT_BOUNDARY_AND_BEFORE_TEST_FEATURE_START",
                 "fit_boundary":"TRAIN_END_EXCLUSIVE",
                 "test_labels":"NOT_AVAILABLE_TO_FIT","actual_windows_approved":False,**AUTHORITY})

def fixture():
    return [seal({"series":s,"decision":t,"feature_start":t-LOOKBACK,
                  "feature_observed":t,"label_end":t+HORIZON,
                  "label_observed":t+HORIZON+(2 if t%7==0 else 0)})
            for t in range(LOOKBACK,LOOKBACK+COUNT) for s in SERIES]

def validate(rows):
    require(type(rows) is list and len(rows)==COUNT*len(SERIES),"complete aligned sample inventory required")
    expected=[(t,s) for t in range(LOOKBACK,LOOKBACK+COUNT) for s in SERIES]
    for r,(t,s) in zip(rows,expected,strict=True):
        require(type(r) is dict and set(r)=={"series","decision","feature_start","feature_observed","label_end","label_observed","sha256"},
                "unexpected sample fields")
        require(r["series"]==s and type(r["decision"]) is int and r["decision"]==t,"mixed, duplicate or unordered sample")
        for k in ("feature_start","feature_observed","label_end","label_observed"):
            require(type(r[k]) is int and 0<=r[k]<=100,"bounded relative metadata required")
        require(r["feature_start"]==t-LOOKBACK and r["feature_start"]<=r["feature_observed"]<=t,
                "future feature or invalid lookback")
        require(r["label_end"]==t+HORIZON and r["label_end"]<=r["label_observed"],"invalid label timing")
        require(r["sha256"]==digest({k:v for k,v in r.items() if k!="sha256"}),"sample digest mismatch")
    return rows

def manifest(rows):
    validate(rows)
    return seal({"classification":"ABSTRACT_SAMPLE_METADATA_MANIFEST_ONLY",
                 "policy_sha256":policy()["sha256"],"rows":len(rows),"rows_sha256":digest(rows)})

def plan(rows,pin):
    m=manifest(rows);expected=manifest(fixture())
    require(type(pin) is str and pin==expected["sha256"] and canonical(m)==canonical(expected),
            "exact fixed metadata manifest required")
    groups={t:[r for r in rows if r["decision"]==t] for t in range(LOOKBACK,LOOKBACK+COUNT)}
    output=[]
    for i,f in enumerate(folds(COUNT,TRAIN,TEST,EMBARGO),1):
        fit=LOOKBACK+f.train_end
        first_test=LOOKBACK+f.test_start
        test_grid=list(range(first_test,LOOKBACK+f.test_end))
        test_feature_start=min(r["feature_start"] for t in test_grid for r in groups[t])
        train_grid=list(range(LOOKBACK+f.train_start,fit))
        kept=[];purged=[]
        for t in train_grid:
            # Purge the entire aligned group, never select one asset after seeing
            # its label. A label ending exactly at the feature start is allowed;
            # the label interval is half-open.
            reasons=[]
            if any(r["label_observed"]>fit for r in groups[t]):reasons.append("LABEL_NOT_OBSERVED_AT_FIT")
            if any(r["label_end"]>test_feature_start for r in groups[t]):reasons.append("LABEL_OVERLAPS_TEST_FEATURE_WINDOW")
            if reasons:purged.append({"decision":t,"reasons":reasons})
            else:kept.append(t)
        require(bool(kept),"empty purged training partition")
        body={"fold":i,"fit_boundary":fit,"first_test_feature_start":test_feature_start,
              "train_decisions":kept,"purged":purged,"embargo_decisions":list(range(fit,first_test)),
              "test_decisions":test_grid,"train_sample_sha256":[r["sha256"] for t in kept for r in groups[t]],
              "test_sample_sha256":[r["sha256"] for t in test_grid for r in groups[t]],
              "fit_performed":False,"test_labels_used_for_fit":False}
        output.append(seal(body))
    tests=[t for f in output for t in f["test_decisions"]]
    require(tests==sorted(set(tests)),"overlapping or unordered tests")
    return seal({"classification":"ABSTRACT_PURGED_WALK_FORWARD_ONLY","policy":policy(),"manifest":m,
                 "folds":output,"fold_count":len(output),"test_decisions":len(tests),
                 "purged_decisions":sum(len(f["purged"]) for f in output),
                 "actual_windows_approved":False,"training_performed":False,
                 "statistical_inference_performed":False,"confirmatory_inference":False,**AUTHORITY})

def qualification():
    rows=fixture()
    return plan(rows,manifest(rows)["sha256"])
