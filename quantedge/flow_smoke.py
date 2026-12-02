"""Hosted fixed funding/flow study on previously examined development dates."""
from datetime import date
from pathlib import Path
from .monthly_data import collect,months
from .funding_data import acquire,FundingMonth
from .flow_study import compare,BUDGET
from .experiment_registry import Registry,canonical,digest

def main():
    from .admission import require_open
    require_open()
    out=Path("data/flow-study");out.mkdir(parents=True,exist_ok=True)
    spot=out/"spot";funding=out/"funding";reg=Registry(out/"experiment.sqlite3")
    start=date(2023,4,1);end=date(2024,12,1)
    for s in ("BTCUSDT","ETHUSDT"):
        if len(collect(spot,s,"1h",start,end))!=21: raise RuntimeError("incomplete spot range")
        pins=[]
        for m in months(s,"1h",start,end):
            i,_=acquire(funding,FundingMonth(s,m.day));pins.append((m.day.isoformat(),i))
        report=compare(spot,funding,reg,s,start,date(2023,12,1),date(2024,1,1),end,date(2025,2,1),date(2025,12,31),tuple(pins))
        saved=reg.inspect(report["campaign_id"])
        if saved["status"]!="COMPLETE" or len(saved["trials"])!=BUDGET: raise RuntimeError("flow trial custody mismatch")
        h=digest(report);(out/(s+".json")).write_text(canonical({"report":report,"sha256":h})+"\n")
        print(canonical({"status":"FUNDING_FLOW_EXPLORATION_ONLY","symbol":s,"attempts":BUDGET,
              "coverage":report["coverage"],"selected":report["training_selected"],
              "candidates":[{"variant":r["variant"],"normal":r["normal"]["metrics"]["total_return"],
                            "stress":r["stress"]["metrics"]["total_return"],"trades":r["normal"]["trades"]["trades"],
                            "screen":r["descriptive_screen"]} for r in report["candidates"]],
              "benchmark":report["benchmarks"]["normal"]["total_return"],"report_sha256":h,
              "holdout_accessed":False,"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__":main()
