"""Predeclared outage exclusion and two-year-span predictive diagnostic."""
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
from .monthly_data import collect,months
from .predictive import registered_segments
from .experiment_registry import Registry,canonical,digest

# Identified by strict run 46932628820, before evaluation of the surviving dataset.
# Exchange maintenance notice: https://www.binance.com/en/support/announcement/detail/813a31506e9f478ea8c1058b425df87a
EXPECTED={"BTCUSDT":1679661581646,"ETHUSDT":1679661583061}
EXCLUDED=date(2023,3,1)

def main():
    from .admission import require_open
    require_open()
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--strict",action="store_true")
    args=p.parse_args()
    a=date(2023,1,1);b=date(2024,12,1);boundary=date(2024,1,1)
    segments=((a,date(2023,2,1)),(date(2023,4,1),b))
    with TemporaryDirectory() as t:
        root=Path(t)/"monthly";reg=Registry(Path(t)/"registry.sqlite3")
        for symbol in ("BTCUSDT","ETHUSDT"):
            acquired=[];excluded=[]
            for spec in months(symbol,"1h",a,b):
                try:
                    result=collect(root,symbol,"1h",spec.day,spec.day)
                except ValueError as exc:
                    expected=f"{spec.filename}: row 565, expected open 1679659200000 and close 1679662799999, observed 1679659200000 and {EXPECTED[symbol]}"
                    if spec.day!=EXCLUDED or str(exc)!=expected: raise
                    excluded.append({"month":spec.day.isoformat(),"reason":str(exc)})
                    print(canonical({"status":"MONTHLY_SOURCE_REJECTED","symbol":symbol,"failure":excluded[-1]}),flush=True)
                    continue
                if spec.day==EXCLUDED: raise RuntimeError("source revision requires exclusion review")
                acquired.extend(result)
            if len(acquired)!=23 or len(excluded)!=1: raise RuntimeError("unexpected archive coverage")
            if args.strict: raise RuntimeError("strict two-year continuity gate remains blocked")
            for x,y in segments:
                again=collect(root,symbol,"1h",x,y)
                if any(v["status"]!="REUSED_VERIFIED" for v in again): raise RuntimeError("monthly reuse failed")
            report=registered_segments(root,symbol,segments,tuple(excluded),boundary,date(2025,2,1),date(2025,12,31),reg)
            if report["verified_candles"]!=16800: raise RuntimeError("unexpected candle count")
            print(canonical({"status":"SEGMENTED_PREDICTIVE_DIAGNOSTIC_ONLY","strict_continuity":"BLOCKED","symbol":symbol,
                  "months":len(acquired),"verified_candles":report["verified_candles"],"exclusions":report["exclusions"],
                  "source_pins":report["source_pins"],"train_rows":report["train_rows"],"test_rows":report["test_rows"],
                  "purged_rows":report["purged_rows"],"evaluation":report["evaluation"],"zero_baseline":report["zero_baseline"],
                  "training_mean_baseline":report["training_mean_baseline"],"report_sha256":digest(report),
                  "holdout_accessed":False,"promotion":"BLOCKED"}),flush=True)
if __name__=="__main__": main()
