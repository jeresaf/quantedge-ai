"""Bounded real-source plumbing smoke; emits metadata only, not performance claims."""
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
import json

from .bulk_data import collect
from .campaign import Plan,run
from .experiment_registry import Registry,digest
from .research_report import describe

def main():
    template=Plan.load("examples/campaign-real-smoke.json")
    with TemporaryDirectory() as temp:
        root=Path(temp)/"history";reg=Registry(Path(temp)/"registry.sqlite3")
        for symbol in ("BTCUSDT","ETHUSDT"):
            plan=replace(template,symbol=symbol)
            acquired=collect(symbol,plan.interval,plan.start,plan.end,root)
            if not acquired["complete"]:
                raise RuntimeError("public acquisition failed: "+json.dumps(acquired))
            report=run(plan,root,reg)
            saved=reg.inspect(report["campaign_id"])
            if saved["status"]!="COMPLETE" or len(saved["trials"])!=10 or any(t["status"]!="OK" for t in saved["trials"]) or report["holdout_accessed"] or report["promotion"]!="BLOCKED":
                raise RuntimeError("campaign plumbing failed")
            diagnostic=describe(reg,report["campaign_id"])
            if diagnostic["promotion"]!="BLOCKED" or diagnostic["additional_backtests"]!=0 or len(diagnostic["folds"])!=2:
                raise RuntimeError("diagnostic plumbing failed")
            print(json.dumps({"diagnostic_report_sha256":diagnostic["report_sha256"],"symbol":symbol,"days":len(acquired["days"]),"hourly_bars":len(acquired["days"])*24,
                "source_pins":[x["dataset_id"] for x in acquired["days"]],"folds":len(report["folds"]),
                "attempts":len(saved["trials"]),"campaign_id":report["campaign_id"],"summary_sha256":digest(report),
                "holdout_accessed":False,"status":"REAL_HISTORY_PLUMBING_ONLY","promotion":"BLOCKED"},sort_keys=True),flush=True)
if __name__=="__main__":
    main()
