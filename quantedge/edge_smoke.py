"""Run fixed economic research on already examined historical dates. Retain summary ledger."""
from datetime import date
from pathlib import Path
import argparse
from .monthly_data import collect
from .edge_study import compare,BUDGET
from .experiment_registry import Registry,canonical,digest

def main():
    from .admission import require_open
    require_open()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,default=Path("data/edge-study"))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    root=a.output/"monthly";reg=Registry(a.output/"experiment.sqlite3")
    start=date(2023,4,1);train_end=date(2023,12,1);test_start=date(2024,1,1);end=date(2024,12,1)
    for s in ("BTCUSDT","ETHUSDT"):
        acquired=collect(root,s,"1h",start,end)
        if len(acquired)!=21: raise RuntimeError("incomplete study coverage")
        report=compare(root,s,start,train_end,test_start,end,date(2025,2,1),date(2025,12,31),reg)
        saved=reg.inspect(report["campaign_id"])
        if saved["status"]!="COMPLETE" or len(saved["trials"])!=BUDGET: raise RuntimeError("trial custody mismatch")
        out={"report":report,"sha256":digest(report)}
        (a.output/(s+".json")).write_text(canonical(out)+"\n",encoding="utf-8")
        print(canonical({"status":"ECONOMIC_EXPLORATION_ONLY","symbol":s,"attempts":report["attempts"],
             "training_bars":report["train_bars"],"evaluation_bars":report["evaluation_bars"],
             "selected":report["candidates"][report["training_selected"]],"benchmark":report["benchmarks"],
             "screens_passed":sum(c["descriptive_screen"] for c in report["candidates"]),
             "random_controls":[{"seed":r["seed"],"normal":r["normal"]["metrics"]["total_return"],"stress":r["stress"]["metrics"]["total_return"]} for r in report["random_controls"]],
             "report_sha256":out["sha256"],"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__":main()
