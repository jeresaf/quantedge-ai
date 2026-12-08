"""Two-day-source structural smoke only. No economic/model experiment."""
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from .positioning import MetricsDay,acquire,verify,features
from .market_data import ArchiveSpec,download,parse_archive
from .experiment_registry import canonical,digest

def main():
    day=date(2024,12,1)
    failures=[]
    with TemporaryDirectory() as t:
        for symbol in ("BTCUSDT","ETHUSDT"):
            spec=MetricsDay(symbol,day)
            try: i,m=acquire(t,spec);events=verify(t,spec,i)
            except ValueError as exc:
                failures.append(symbol)
                print(canonical({"status":"POSITIONING_SOURCE_REJECTED","symbol":symbol,"reason":str(exc)}),flush=True)
                continue
            spot=ArchiveSpec(symbol,"1h",day);bars=parse_archive(spot,*download(spot))
            rows=tuple(features(bars,events))
            report={"status":"POSITIONING_SOURCE_STRUCTURE_ONLY","symbol":symbol,"dataset_id":i,
                    "manifest":m,"spot_rows":len(rows),"matched_quantity":sum(r["reported_open_interest"] is not None for r in rows),
                    "matched_change":sum(r["reported_quantity_change_1h"] is not None for r in rows),
                    "features_sha256":digest(rows),"promotion":"BLOCKED"}
            if not report["matched_quantity"]:raise ValueError("no matched open-interest observations")
            print(canonical(report),flush=True)
    if failures: raise ValueError("positioning source qualification blocked: "+",".join(failures))
if __name__=="__main__":main()
