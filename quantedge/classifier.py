"""Fixed L2 logistic classification laboratory; no registered or paid execution.

Pure in-memory engineering primitives. No CLI, archive loader, or production
admission path. Caller is trusted to supply synthetic inputs during the freeze.
"""
from dataclasses import dataclass
from datetime import datetime,timedelta
from math import exp,log,log1p,fsum,sqrt,isfinite
from decimal import Context,localcontext
from .multiframe import checked,features,FEATURE_NAMES
from .experiment_registry import digest
from .admission import protect_dates

WIDTH=len(FEATURE_NAMES)
PENALTY=.01
ITERATIONS=400
MAX_ITERATIONS=2000
GRADIENT_TOLERANCE=1e-3

@dataclass(frozen=True)
class Observation:
    available:datetime
    label_end:datetime
    x:tuple
    y:int

def examples(bars):
    bars=checked(bars)
    for i,row in enumerate(features(bars)):
        if i+3>=len(bars): break
        if any(v is None for v in row["values"]): continue
        # The same delayed open-to-open direction as the earlier ridge baseline.
        x=tuple(float(v) for v in row["values"])
        y=int(bars[i+3].open>bars[i+2].open)
        yield Observation(row["available_at"],bars[i+3].open_time,x,y)

def validate(rows,*,width=WIDTH):
    if type(width) is not int or not 1<=width<=32: raise ValueError('invalid feature width')
    rows=tuple(rows)
    if not 100<=len(rows)<=50000: raise ValueError("bounded observations required")
    previous=None
    for r in rows:
        if type(r) is not Observation or not isinstance(r.available,datetime) or not isinstance(r.label_end,datetime):
            raise ValueError("invalid observation")
        if r.available.utcoffset()!=timedelta(0) or r.label_end.utcoffset()!=timedelta(0) or r.available.minute or r.available.second or r.available.microsecond or r.label_end!=r.available+timedelta(hours=2):
            raise ValueError("invalid feature/label times")
        protect_dates(r.available.date(),r.label_end.date())
        if previous is not None and r.available<=previous: raise ValueError("unordered observation")
        if type(r.x) is not tuple or len(r.x)!=width or any(type(v) not in (float,int) or not isfinite(v) or abs(v)>1e6 for v in r.x) or type(r.y) is not int or r.y not in (0,1):
            raise ValueError("invalid feature or binary label")
        previous=r.available
    return rows

def split(rows,boundary,*,width=WIDTH):
    rows=validate(rows,width=width)
    if not isinstance(boundary,datetime) or boundary.utcoffset()!=timedelta(0): raise ValueError("UTC boundary required")
    train=tuple(r for r in rows if r.label_end<boundary)
    test=tuple(r for r in rows if r.available>=boundary)
    if min(len(train),len(test))<100: raise ValueError("insufficient chronological split")
    return train,test,len(rows)-len(train)-len(test)

def sigmoid(z):
    if z>=0: return 1/(1+exp(-z))
    e=exp(z);return e/(1+e)

def normalize(x,means,scales):
    return tuple((v-m)/s for v,m,s in zip(x,means,scales,strict=True))

def fit(rows,*,width=WIDTH):
    rows=validate(rows,width=width);n=len(rows)
    prior=fsum(r.y for r in rows)/n
    if not 0<prior<1: raise ValueError("both training classes required")
    means=tuple(fsum(r.x[j] for r in rows)/n for j in range(width))
    scales=tuple(max(1e-12,sqrt(fsum((r.x[j]-means[j])**2 for r in rows)/n)) for j in range(width))
    xs=[(1.0,*normalize(r.x,means,scales)) for r in rows]
    # Upper bound on Hessian spectral norm using the trace of X'X/n.
    step=1/(.25*fsum(fsum(v*v for v in x) for x in xs)/n+PENALTY)
    w=[log(prior/(1-prior))]+[0.0]*width
    def gradient():
        errors=[sigmoid(fsum(a*b for a,b in zip(x,w)))-r.y for x,r in zip(xs,rows)]
        return [fsum(e*x[j] for e,x in zip(errors,xs))/n+(PENALTY*w[j] if j else 0) for j in range(width+1)]
    for iteration in range(MAX_ITERATIONS+1):
        g=gradient();residual=sqrt(fsum(v*v for v in g))
        if not isfinite(residual): raise ValueError("nonfinite optimizer gradient")
        if iteration>=ITERATIONS and residual<=GRADIENT_TOLERANCE: break
        if iteration==MAX_ITERATIONS: raise ValueError("fixed optimizer failed convergence check")
        w=[a-step*b for a,b in zip(w,g)]
    return {"means":means,"scales":scales,"weights":tuple(w),"training_prior":prior,
            "penalty":PENALTY,"iterations":iteration,"iteration_limit":MAX_ITERATIONS,"gradient_norm":residual}

def predict(model,x):
    width=len(model['means'])
    if not 1<=width<=32 or len(model['scales'])!=width or len(model['weights'])!=width+1:
        raise ValueError('invalid model dimensions')
    if type(x) is not tuple or len(x)!=width or any(type(v) not in (int,float) or not isfinite(v) or abs(v)>1e6 for v in x):
        raise ValueError("invalid prediction features")
    z=fsum(a*b for a,b in zip(model["weights"],(1.0,*normalize(x,model["means"],model["scales"])),strict=True))
    if not isfinite(z): raise ValueError("invalid prediction score")
    return sigmoid(z)

def metrics(actual,probabilities):
    actual=tuple(actual);p=tuple(probabilities);n=len(actual)
    if not n or len(p)!=n or any(type(y) is not int or y not in (0,1) for y in actual) or any(not isfinite(v) or not 0<=v<=1 for v in p):
        raise ValueError("invalid probability evaluation")
    clipped=[min(1-1e-15,max(1e-15,v)) for v in p]
    return {"observations":n,"brier":fsum((y-v)**2 for y,v in zip(actual,p))/n,
            "log_loss":-fsum(y*log(v)+(1-y)*log1p(-v) for y,v in zip(actual,clipped))/n,
            "accuracy":sum(y==int(v>=.5) for y,v in zip(actual,p))/n,
            "positive_fraction":fsum(actual)/n}

def evaluate(rows,boundary):
    """Engineering diagnostic only: no actual research admission or promotion."""
    train,test,purged=split(rows,boundary);model=fit(train)
    actual=[r.y for r in test];pred=[predict(model,r.x) for r in test]
    payload={"classification":"UNQUALIFIED_CLASSIFIER_DIAGNOSTIC","feature_names":FEATURE_NAMES,
             "model":model,"train_rows":len(train),"test_rows":len(test),"purged_rows":purged,
             "last_training_label":train[-1].label_end.isoformat(),"first_test_feature":test[0].available.isoformat(),
             "metrics":metrics(actual,pred),"constant_prior_baseline":metrics(actual,[model["training_prior"]]*len(actual)),
             "balanced_baseline":metrics(actual,[.5]*len(actual)),
             "input_sha256":digest([{"available":r.available.isoformat(),"label_end":r.label_end.isoformat(),"x":r.x,"y":r.y} for r in (*train,*test)]),
             "prediction_sha256":digest(pred),"confirmatory_inference":False,"production_admission":False,"promotion":"BLOCKED"}
    return dict(payload,report_sha256=digest(payload))
