"""Fixed depth-two probability tree and chronological classifier comparison.

In-memory engineering only. No market acquisition, production grants or search.
"""
from math import fsum
from .classifier import validate,split,fit as logistic_fit,predict as logistic_predict,metrics,WIDTH
from .experiment_registry import digest

MIN_LEAF=20
MAX_DEPTH=2

def fit(rows,*,width=WIDTH):
    rows=validate(rows,width=width)
    def node(data,depth):
        n=len(data);positives=sum(r.y for r in data)
        leaf={"probability":(positives+1)/(n+2),"rows":n}
        if depth==MAX_DEPTH or n<2*MIN_LEAF or positives in (0,n): return leaf
        base=positives*(n-positives)/n
        best=None
        for j in range(width):
            values=sorted(r.x[j] for r in data)
            # Fixed training-only quantile candidates; deterministic lexical tie break.
            for threshold in sorted({values[(n-1)*k//4] for k in (1,2,3)}):
                left=tuple(r for r in data if r.x[j]<=threshold);right=tuple(r for r in data if r.x[j]>threshold)
                if min(len(left),len(right))<MIN_LEAF: continue
                a=sum(r.y for r in left);b=positives-a
                impurity=a*(len(left)-a)/len(left)+b*(len(right)-b)/len(right)
                gain=base-impurity
                if gain>1e-12 and (best is None or gain>best[0]+1e-12):
                    best=(gain,j,threshold,left,right)
        if best is None:return leaf
        _,j,t,left,right=best
        return {"feature":j,"threshold":t,"rows":n,"left":node(left,depth+1),"right":node(right,depth+1)}
    return {"tree":node(rows,0),"depth_limit":MAX_DEPTH,"min_leaf":MIN_LEAF,"feature_width":width,"training_prior":sum(r.y for r in rows)/len(rows)}

def predict(model,x):
    from math import isfinite
    width=model.get('feature_width',WIDTH)
    if type(width) is not int or not 1<=width<=32: raise ValueError('invalid tree width')
    if type(x) is not tuple or len(x)!=width or any(type(v) not in (int,float) or not isfinite(v) or abs(v)>1e6 for v in x):
        raise ValueError("invalid tree features")
    n=model["tree"]
    for _ in range(MAX_DEPTH+1):
        if "probability" in n:return n["probability"]
        n=n["left"] if x[n["feature"]]<=n["threshold"] else n["right"]
    raise ValueError("invalid tree depth")

def compare(rows,boundary):
    train,test,purged=split(rows,boundary)
    logit=logistic_fit(train);tree=fit(train)
    y=[r.y for r in test]
    predictions={"logistic":[logistic_predict(logit,r.x) for r in test],
                 "depth_two_tree":[predict(tree,r.x) for r in test],
                 "training_prior":[tree["training_prior"]]*len(y),"balanced":[.5]*len(y)}
    result={"classification":"IN_MEMORY_MODEL_DIAGNOSTIC_ONLY","train_rows":len(train),"test_rows":len(test),"purged_rows":purged,
            "last_training_label":train[-1].label_end.isoformat(),"first_test_feature":test[0].available.isoformat(),
            "models":{"logistic":logit,"depth_two_tree":tree},"metrics":{k:metrics(y,p) for k,p in predictions.items()},
            "prediction_sha256":{k:digest(p) for k,p in predictions.items()},
            "input_sha256":digest([{"available":r.available.isoformat(),"label_end":r.label_end.isoformat(),"x":r.x,"y":r.y} for r in (*train,*test)]),
            "selection":None,"production_admission":False,"confirmatory_inference":False,"promotion":"BLOCKED"}
    return dict(result,report_sha256=digest(result))
