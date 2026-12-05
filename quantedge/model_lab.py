"""Predeclared comparative feature ablation, with disjoint chronological test blocks.

Pure in-memory diagnostics. No acquisition, registered campaign, calibration
fitting or automatic model/strategy selection. Synthetic qualification only.
"""
from datetime import datetime,timedelta
from math import fsum
from .unified_features import NAMES,REGIMES
from .classifier import Observation,validate,fit as logistic_fit,predict as logistic_predict,metrics
from .tree_classifier import fit as tree_fit,predict as tree_predict
from .experiment_registry import digest

GROUPS={"price":tuple(range(7)),"price_funding":tuple(range(8)),
        "price_positioning":(*range(7),8),"price_derivatives":tuple(range(9)),
        "all":tuple(range(len(NAMES)))}
MODELS=("logistic","depth_two_tree")

def reliability(actual,pred):
    bins=[]
    for j in range(5):
        pairs=[(y,p) for y,p in zip(actual,pred,strict=True) if min(4,int(p*5))==j]
        if pairs:
            n=len(pairs);bins.append({"bin":j,"count":n,"mean_probability":fsum(p for _,p in pairs)/n,"positive_fraction":fsum(y for y,_ in pairs)/n})
        else: bins.append({"bin":j,"count":0,"mean_probability":None,"positive_fraction":None})
    return {"bins":bins,"ece_descriptive":fsum(b["count"]*abs(b["mean_probability"]-b["positive_fraction"]) for b in bins if b["count"])/len(actual)}

def scores(test,prob):
    y=[r["y"] for r in test]
    result={"overall":metrics(y,prob),"reliability":reliability(y,prob),"regimes":{}}
    for regime in REGIMES:
        pairs=[(r["y"],p) for r,p in zip(test,prob,strict=True) if r["regime"]==regime]
        result["regimes"][regime]=metrics(*zip(*pairs)) if pairs else None
    return result

def compare(examples,boundaries):
    rows=tuple(examples)
    if not 200<=len(rows)<=5000 or type(boundaries) is not tuple or not 1<=len(boundaries)<=3:
        raise ValueError("bounded comparative programme required")
    for r in rows:
        if type(r) is not dict or set(r)!={"available","label_end","x","y","regime"} or r["regime"] not in REGIMES or r["regime"]=="WARMUP":
            raise ValueError("invalid complete-case observation")
    validate(tuple(Observation(r["available"],r["label_end"],r["x"],r["y"]) for r in rows),width=len(NAMES))
    folds=[];prior_end=None
    for pair in boundaries:
        if type(pair) is not tuple or len(pair)!=2: raise ValueError("explicit evaluation bounds required")
        start,end=pair
        if any(not isinstance(t,datetime) or t.utcoffset()!=timedelta(0) or t.minute or t.second or t.microsecond for t in pair) or not start<end or (prior_end is not None and start<prior_end):
            raise ValueError("invalid or overlapping fold")
        train=tuple(r for r in rows if r["label_end"]<start)
        test=tuple(r for r in rows if start<=r["available"] and r["label_end"]<end)
        if min(len(train),len(test))<100: raise ValueError("insufficient fold coverage")
        prior_end=end
        y=[r["y"] for r in test];prior=fsum(r["y"] for r in train)/len(train)
        result={"start":start.isoformat(),"end_exclusive":end.isoformat(),"train_rows":len(train),"test_rows":len(test),
                "purged_before":sum(r["available"]<start<=r["label_end"] for r in rows),
                "purged_at_end":sum(start<=r["available"]<end<=r["label_end"] for r in rows),
                "last_train_label":train[-1]["label_end"].isoformat(),
                "test_axis_sha256":digest([r["available"].isoformat() for r in test]),
                "baseline":{"training_prior":scores(test,[prior]*len(y)),"balanced":scores(test,[.5]*len(y))},"variants":{}}
        for name,indices in GROUPS.items():
            xtrain=tuple(Observation(r["available"],r["label_end"],tuple(r["x"][i] for i in indices),r["y"]) for r in train)
            xtest=[tuple(r["x"][i] for i in indices) for r in test]
            variant={}
            for key,fit,predict in (("logistic",logistic_fit,logistic_predict),("depth_two_tree",tree_fit,tree_predict)):
                model=fit(xtrain,width=len(indices));prob=[predict(model,x) for x in xtest]
                variant[key]={"model":model,"scores":scores(test,prob),"prediction_sha256":digest(prob)}
            result["variants"][name]={"features":[NAMES[i] for i in indices],"models":variant}
        folds.append(result)
    report={"classification":"IN_MEMORY_COMPARATIVE_DIAGNOSTIC_ONLY","feature_names":NAMES,"folds":folds,
            "model_fits":len(folds)*len(GROUPS)*len(MODELS),"input_sha256":digest(rows),
            "missing_policy":"COMMON_COMPLETE_CASES_ONLY","selection":None,"calibration_fitted":False,
            "confirmatory_inference":False,"production_admission":False,"promotion":"BLOCKED"}
    return dict(report,report_sha256=digest(report))
