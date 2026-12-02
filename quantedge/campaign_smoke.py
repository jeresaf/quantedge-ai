"""Bounded real-source plumbing smoke; emits metadata only, not performance claims."""
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
import json

from .bulk_data import collect
from .campaign import Plan
from .agents import execute
from .agent_audit import Audit
from .agent_contracts import Source,FixtureProvider
from .experiment_registry import Registry,digest
from .research_report import describe
from .paper_replay import run_replay
from .historical_runtime import run_history

def main():
    template=Plan.load("examples/campaign-real-smoke.json")
    with TemporaryDirectory() as temp:
        root=Path(temp)/"history";reg=Registry(Path(temp)/"registry.sqlite3")
        audit=Audit(Path(temp)/"agents.sqlite3")
        sources=(Source("smoke","Smoke test research note","Evaluate only registered hypotheses; no promotion."),)
        for symbol in ("BTCUSDT","ETHUSDT"):
            plan=replace(template,symbol=symbol)
            acquired=collect(symbol,plan.interval,plan.start,plan.end,root)
            if not acquired["complete"]:
                raise RuntimeError("public acquisition failed: "+json.dumps(acquired))
            artifact=execute(plan,root,reg,audit,FixtureProvider(),sources)
            saved=reg.inspect(artifact["campaign_id"]);report=saved["summary"]
            chain=audit.inspect(artifact["task_id"])
            if chain[-1]["stage"]!="COMPLETE" or len(chain)!=7 or artifact["promotion"]!="BLOCKED":
                raise RuntimeError("agent orchestration failed")
            if saved["status"]!="COMPLETE" or len(saved["trials"])!=10 or any(t["status"]!="OK" for t in saved["trials"]) or report["holdout_accessed"] or report["promotion"]!="BLOCKED":
                raise RuntimeError("campaign plumbing failed")
            diagnostic=describe(reg,report["campaign_id"])
            if diagnostic["promotion"]!="BLOCKED" or diagnostic["additional_backtests"]!=0 or len(diagnostic["folds"])!=2:
                raise RuntimeError("diagnostic plumbing failed")
            paper=run_replay(root,symbol,plan.interval,plan.start,plan.end,Path(temp)/(symbol+"-paper.sqlite3"))
            print(json.dumps(paper,sort_keys=True),flush=True)
            print(json.dumps({"agent_task_id":artifact["task_id"],"agent_artifact_sha256":artifact["artifact_sha256"],"agent_stages":len(chain),"provider":"DETERMINISTIC_FIXTURE","diagnostic_report_sha256":diagnostic["report_sha256"],"symbol":symbol,"days":len(acquired["days"]),"hourly_bars":len(acquired["days"])*24,
                "source_pins":[x["dataset_id"] for x in acquired["days"]],"folds":len(report["folds"]),
                "attempts":len(saved["trials"]),"campaign_id":report["campaign_id"],"summary_sha256":digest(report),
                "holdout_accessed":False,"status":"REAL_HISTORY_PLUMBING_ONLY","promotion":"BLOCKED"},sort_keys=True),flush=True)
        portfolio=run_history(root,template.interval,template.start,template.end,Path(temp)/"shared-portfolio.sqlite3")
        if portfolio["frames"]!=168 or portfolio["promotion"]!="BLOCKED" or portfolio["real_orders"]!=0 or portfolio["fills"]<1:
            raise RuntimeError("historical portfolio smoke failed")
        print(json.dumps(portfolio,sort_keys=True,default=str),flush=True)
if __name__=="__main__":
    main()
