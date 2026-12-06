"""Fabricated-data-only bar-to-model-to-risk-gateway qualification.

No arbitrary dataset loader, provider, production authorization or broker.
Public library helpers are trusted in-memory engineering functions.
"""
from datetime import datetime,timedelta,timezone
from decimal import Decimal as D,Context,localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from .market_data import Candle
from .funding_data import Funding
from .positioning import Positioning
from .unified_features import Segment,dataset,NAMES
from .classifier import Observation,metrics
from .tree_classifier import fit,predict
from .calibration import fit as calibrate,estimate
from .portfolio import Portfolio,PortfolioPolicy,SYMBOLS,stop_size
from .portfolio_journal import PortfolioJournal
from .paper_execution import lot
from .multiframe import checked
from .target_controls import shifted_controls
from .quant_math import equity_summary
from .experiment_registry import digest,canonical
from .admin import snapshot,publish

START=datetime(2024,1,1,tzinfo=timezone.utc)
N=800
TRAIN_END=START+timedelta(hours=340)
CAL_END=START+timedelta(hours=560)
STOP=D(".05")
ALLOCATION=D(".04")
EXPOSURE_TOL=D(".002")

def fixture():
    # Deliberately fabricated, predictable price cycles, not market data.
    markets={s:[] for s in SYMBOLS}
    for i in range(N):
        t=START+timedelta(hours=i)
        for s in SYMBOLS:
            def level(j):
                k=j%40
                return D(100)+(D(k if k<=20 else 40-k) if s=="BTCUSDT" else D(0))
            o,c=level(i),level(i+1)
            markets[s].append(Candle("binance:spot:"+s,"1h",t,t+timedelta(hours=1),o,max(o,c)+1,min(o,c)-1,c,
                                     D(10000),D(1000000),100,D(7000 if c>o else 3000),D(500000)))
    bars=tuple(markets["BTCUSDT"])
    funding=tuple(Funding("BTCUSDT",b.open_time,8,D(".0008") if i%5<3 else D("-.0008")) for i,b in enumerate(bars[::8]))
    positioning=tuple(Positioning("BTCUSDT",b.open_time,D(1000+i),D(100000+i)) for i,b in enumerate(bars))
    return Segment(bars,funding,positioning),{s:tuple(v) for s,v in markets.items()}

def fixture_digest(segment,series):
    from dataclasses import asdict
    return digest({"segment":asdict(segment),"markets":{s:[asdict(b) for b in series[s]] for s in SYMBOLS}})

def plan(segment,policy):
    d=dataset((segment,));bars=segment.bars
    index={b.open_time:b for b in bars}
    rr=d["examples"]
    train=tuple(r for r in rr if r["label_end"]<TRAIN_END)
    cal=tuple(r for r in rr if TRAIN_END<=r["available"] and r["label_end"]<CAL_END)
    test=tuple(r for r in rr if r["available"]>CAL_END)
    if min(len(train),len(cal),len(test))<100: raise ValueError("insufficient three-way sample")
    model=fit(tuple(Observation(r["available"],r["label_end"],r["x"],r["y"]) for r in train),width=len(NAMES))
    with localcontext(Context(prec=40)):
        payoffs=[index[r["label_end"]].open/index[r["label_end"]-timedelta(hours=1)].open-1 for r in cal]
    if any(int(x>0)!=r["y"] for r,x in zip(cal,payoffs,strict=True)): raise ValueError("calibration label mismatch")
    calibration=calibrate([predict(model,r["x"]) for r in cal],payoffs)
    raw=[];actual=[];adjusted=[];adjusted_actual=[];decisions={}
    for r in test:
        p=predict(model,r["x"]);e=estimate(calibration,p,policy.costs)
        raw.append(p);actual.append(r["y"])
        if e["probability"] is not None:
            adjusted.append(float(e["probability"]));adjusted_actual.append(r["y"])
        decisions[r["available"]]=e
    targets=tuple("BTCUSDT" if decisions.get(b.end_time,{}).get("target",False) else "CASH" for b in bars if b.open_time>=CAL_END)
    report={"dataset_sha256":d["dataset_sha256"],"model_sha256":digest(model),"calibration_sha256":digest(calibration),
            "train_rows":len(train),"calibration_rows":len(cal),"test_rows":len(test),
            "last_train_label":train[-1]["label_end"].isoformat(),"first_cal_feature":cal[0]["available"].isoformat(),
            "last_cal_label":cal[-1]["label_end"].isoformat(),"first_test_feature":test[0]["available"].isoformat(),
            "test_raw_metrics":metrics(actual,raw),"calibrated_coverage":len(adjusted),
            "test_calibrated_metrics":metrics(adjusted_actual,adjusted) if adjusted else None,
            "same_subset_raw_metrics":metrics([r["y"] for r,p in zip(test,raw) if decisions[r["available"]]["probability"] is not None],
                                              [p for r,p in zip(test,raw) if decisions[r["available"]]["probability"] is not None]) if adjusted else None,
            "calibration":calibration,"long_targets":targets.count("BTCUSDT"),
            "decision_sha256":digest({k.isoformat():v for k,v in decisions.items()}),"targets_sha256":digest(targets)}
    return targets,report

def execute(series,targets,policy):
    bars={s:checked(series[s]) for s in SYMBOLS};targets=tuple(targets);n=len(targets)
    if not 1<=n<=2000 or any(len(v)!=n for v in bars.values()) or any(t not in ("CASH","BTCUSDT") for t in targets):
        raise ValueError("invalid synthetic execution sequence")
    book=Portfolio(policy);commands=[];curve=[];exposures=[];rejections=0;rearm=True
    def emit(cid,cmd):
        nonlocal rejections
        r=book.apply(cmd,cid);commands.append((cid,cmd))
        rejections+=r["result"]["status"]=="REJECTED"
        return r
    with localcontext(Context(prec=60)):
        for i,target in enumerate(targets):
            b=bars["BTCUSDT"][i];markets={}
            for s in SYMBOLS:
                x=bars[s][i]
                if x.instrument!="binance:spot:"+s or x.open_time!=b.open_time:raise ValueError("unaligned frame")
                markets[s]={k:format(getattr(x,k),"f") for k in ("open","high","low","close","volume")}
            r=emit(f"frame-{i}",{"type":"frame","interval":"1h","open_time":b.open_time.isoformat(),"markets":markets})
            state=r["state"];eq=D(state["equity"]);curve.append(eq);exposures.append(D(state["aggregate_exposure"])/eq)
            p=book.positions["BTCUSDT"]
            if target=="CASH":rearm=True
            stop=bool(p.qty and p.mark<=p.basis/p.qty*(1-STOP))
            reducing=target=="CASH" or stop or book.blocked()
            if reducing:
                if stop or book.blocked():rearm=False
                if book.active("BTCUSDT") and book.orders["BTCUSDT"].side=="BUY":
                    emit(f"cancel-{i}",{"type":"cancel","symbol":"BTCUSDT","order_id":book.orders["BTCUSDT"].order_id})
                if p.qty and not book.active("BTCUSDT"):
                    emit(f"sell-{i}",{"type":"submit","symbol":"BTCUSDT","side":"SELL","quantity":format(p.qty,"f"),"limit":None})
            elif rearm and not p.qty and not book.active("BTCUSDT"):
                q=stop_size(book,"BTCUSDT",p.mark*(1-STOP))
                q=min(q,lot(policy.initial*ALLOCATION/policy.costs.execution(p.mark,"BUY")))
                if q:emit(f"buy-{i}",{"type":"submit","symbol":"BTCUSDT","side":"BUY","quantity":format(q,"f"),"limit":None})
        result={"metrics":equity_summary(policy.initial,curve),"mean_marked_exposure":sum(exposures)/n,
                "held_bars":sum(x>0 for x in exposures),"fills":len(book.fills),"rejections":rejections,
                "fees":book.fees,"state":book.snapshot(),"curve_sha256":digest(curve),"exposure_sha256":digest(exposures)}
    return commands,result

def _direct(label,inputs,operation):
    return operation()

def run(directory):
    return _run(directory,_direct)

def _run(directory,trial):
    directory=Path(directory)
    if directory.exists():raise ValueError("fresh output required")
    segment,series=fixture();policy=PortfolioPolicy()
    targets,analysis=trial('model-calibration',{'fixture_sha256':fixture_digest(segment,series),'policy':policy.record()},lambda:plan(segment,policy))
    test={s:tuple(b for b in series[s] if b.open_time>=CAL_END) for s in SYMBOLS}
    commands,main=trial('candidate-execution',{'targets_sha256':digest(targets),'policy':policy.record()},lambda:execute(test,targets,policy))
    controls=shifted_controls((targets,),count=5,min_shift=24)
    comparisons=[]
    for j,item in enumerate(controls["controls"]):
        _,r=trial(f"control-{j}",{"targets_sha256":item["sha256"],"offsets":item["offsets"],"policy":policy.record()},lambda:execute(test,item["segments"][0],policy))
        delta=abs(r["mean_marked_exposure"]-main["mean_marked_exposure"])
        comparisons.append({"offset":item["offsets"][0],"metrics":r["metrics"],"fills":r["fills"],"fees":r["fees"],
                            "mean_marked_exposure":r["mean_marked_exposure"],"absolute_exposure_difference":delta,
                            "within_declared_mean_tolerance":delta<=EXPOSURE_TOL})
    directory.mkdir(parents=True)
    journal=PortfolioJournal(directory/"paper.sqlite3",policy);head=journal.inspect()["head"]
    journal.apply_many(commands,expected_head=head)
    retained=PortfolioJournal.read_existing(directory/"paper.sqlite3",policy).inspect()
    if retained["state"]!=main["state"] or retained["events"]!=len(commands) or len(retained["fills"])!=main["fills"]:
        raise ValueError("synthetic journal replay mismatch")
    report={"status":"SYNTHETIC_END_TO_END_ONLY","analysis":analysis,"execution":main,"controls":comparisons,
            "exposure_tolerance":EXPOSURE_TOL,"exact_exposure_match":False,"journal_head":retained["head"],
            "journal_events":retained["events"],"real_orders":0,"production_admission":False,
            "holdout_accessed":False,"promotion":"BLOCKED"}
    envelope=dict(report,report_sha256=digest(report))
    (directory/"report.json").write_text(canonical(envelope)+"\n")
    publish(directory/"dashboard.json",snapshot(PortfolioJournal.read_existing(directory/"paper.sqlite3",policy),research=(envelope,)))
    return envelope

def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,help="fresh directory for fabricated-data evidence")
    args=parser.parse_args()
    if args.output is not None:
        print(canonical(run(args.output)))
    else:
        with TemporaryDirectory() as t:
            print(canonical(run(Path(t)/"qualification")))
if __name__=="__main__":main()
