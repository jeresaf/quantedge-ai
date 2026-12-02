"""Fixed two-year research acquisition and predictive diagnostic; logs metadata only."""
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from .monthly_data import collect
from .predictive import registered
from .experiment_registry import Registry,canonical,digest

def main():
    a=date(2023,1,1);b=date(2024,12,1);boundary=date(2024,1,1)
    with TemporaryDirectory() as t:
        root=Path(t)/"monthly";reg=Registry(Path(t)/"registry.sqlite3")
        for symbol in ("BTCUSDT","ETHUSDT"):
            acquired=collect(root,symbol,"1h",a,b)
            again=collect(root,symbol,"1h",a,b)
            if len(acquired)!=24 or any(x["status"]!="REUSED_VERIFIED" for x in again):
                raise RuntimeError("monthly acquisition incomplete")
            report=registered(root,symbol,a,b,boundary,date(2025,2,1),date(2025,12,31),reg)
            print(canonical({"status":"MULTI_YEAR_PREDICTIVE_DIAGNOSTIC_ONLY","symbol":symbol,
                  "months":len(acquired),"expected_candles":17544,"source_pins":report["source_pins"],
                  "train_rows":report["train_rows"],"test_rows":report["test_rows"],"purged_rows":report["purged_rows"],
                  "evaluation":report["evaluation"],"zero_baseline":report["zero_baseline"],
                  "training_mean_baseline":report["training_mean_baseline"],"report_sha256":digest(report),
                  "holdout_accessed":False,"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__": main()
