"""Bounded hosted rotation experiment; no reserved dates acquired."""
from pathlib import Path
from datetime import date
from .monthly_data import collect
from .rotation import SYMBOLS
from .rotation_study import compare,BUDGET
from .experiment_registry import Registry,canonical,digest

def main():
    from .admission import require_open
    require_open()
    out=Path("data/rotation-study");out.mkdir(parents=True,exist_ok=True)
    root=out/"monthly";reg=Registry(out/"experiment.sqlite3")
    start=date(2023,4,1);end=date(2024,12,1)
    for s in SYMBOLS:
        if len(collect(root,s,"1h",start,end))!=21: raise RuntimeError("incomplete acquisition")
    report=compare(root,reg,start,date(2023,12,1),date(2024,1,1),end,date(2025,2,1),date(2025,12,31))
    saved=reg.inspect(report["campaign_id"])
    if saved["status"]!="COMPLETE" or len(saved["trials"])!=BUDGET: raise RuntimeError("rotation ledger mismatch")
    h=digest(report);(out/"report.json").write_text(canonical({"report":report,"sha256":h})+"\n")
    print(canonical({"status":"ROTATION_EXPLORATION_ONLY","attempts":report["attempts"],
        "training_frames":report["training_frames"],"evaluation_frames":report["evaluation_frames"],
        "selected":report["candidates"][report["selected"]],"benchmark":report["benchmarks"],
        "screens_passed":sum(r["descriptive_screen"] for r in report["candidates"]),
        "controls":[{"seed":r["seed"],"normal":r["normal"]["metrics"]["total_return"],"stress":r["stress"]["metrics"]["total_return"]} for r in report["random_controls"]],
        "report_sha256":h,"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__":main()
