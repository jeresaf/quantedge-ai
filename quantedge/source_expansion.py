"""Four-year source inventory and bounded funding/spot join qualification.

Known or unexpected source rejections are retained explicitly. A successful
inventory job is not a strict continuous-data gate or a strategy evaluation.
"""
from datetime import date
from pathlib import Path
from .monthly_data import months,collect,selection,replay,next_month,verify,Month
from .funding_data import FundingMonth,acquire,verify as funding_verify,features
from .experiment_registry import canonical,digest
from .market_data import ASSETS
from urllib.error import HTTPError

START=date(2021,1,1)
END=date(2024,12,1)
SMOKE=date(2024,12,1)

def inventory(root,symbol,*,collector=collect):
    rows=[]
    for spec in months(symbol,"1h",START,END):
        try:
            item=collector(root,symbol,"1h",spec.day,spec.day)[0]
            rows.append({"month":spec.day.isoformat(),"status":"VERIFIED","dataset_id":item["dataset_id"],
                         "candles":spec.days*24})
        except ValueError as exc:
            rows.append({"month":spec.day.isoformat(),"status":"REJECTED","reason":str(exc),"candles":0})
        except HTTPError as exc:
            if exc.code!=404: raise
            rows.append({"month":spec.day.isoformat(),"status":"MISSING","reason":"HTTP 404","candles":0})
    return {"symbol":symbol,"requested":len(rows),"verified":sum(x["status"]=="VERIFIED" for x in rows),
            "candles":sum(x["candles"] for x in rows),"months":rows,
            "strict_continuity":"PASS" if all(x["status"]=="VERIFIED" for x in rows) else "BLOCKED"}

def main():
    out=Path("data/source-expansion");out.mkdir(parents=True,exist_ok=True)
    spot=out/"spot";funding=out/"funding"
    for s in ASSETS:
        report=inventory(spot,s)
        (out/(s+"-inventory.json")).write_text(canonical(report)+"\n")
        print(canonical({"status":"SOURCE_INVENTORY_ONLY","symbol":s,"requested":report["requested"],"verified":report["verified"],
                         "candles":report["candles"],"strict_continuity":report["strict_continuity"],
                         "rejections":[r for r in report["months"] if r["status"]!="VERIFIED"],"manifest_sha256":digest(report)}),flush=True)
    failures=[]
    for s in ASSETS:
        spec=FundingMonth(s,SMOKE)
        try: identity,m=acquire(funding,spec)
        except ValueError as exc:
            error={"status":"FUNDING_SOURCE_REJECTED","symbol":s,"error":str(exc)}
            (out/(s+"-funding-error.json")).write_text(canonical(error)+"\n")
            print(canonical(error),flush=True);failures.append(s);continue
        events=funding_verify(funding,spec,identity)
        pins=selection(spot,s,"1h",SMOKE,SMOKE)
        joined=tuple(features(replay(spot,s,"1h",pins),events))
        matched=sum(x["funding_rate"] is not None for x in joined)
        if not 0<matched<=len(joined): raise ValueError("no joined funding observations")
        result={"status":"DERIVATIVES_FEATURE_PLUMBING_ONLY","symbol":s,"funding_dataset_id":identity,
                "funding_manifest":m,"spot_pins":pins,"spot_rows":len(joined),"matched":matched,"unmatched":len(joined)-matched,
                "imbalance_rows":sum(x["taker_base_imbalance"] is not None for x in joined),
                "feature_sha256":digest(joined),"holdout_accessed":False,"promotion":"BLOCKED"}
        (out/(s+"-funding.json")).write_text(canonical(result)+"\n")
        print(canonical(result),flush=True)
    if failures: raise ValueError("funding qualification failed: "+",".join(failures))
    print(canonical({"status":"INVENTORY_COMPLETE","holdout_accessed":False,"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__": main()
