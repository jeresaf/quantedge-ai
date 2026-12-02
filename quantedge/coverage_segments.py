"""Derive explicit complete-month contiguous ranges from a strict inventory."""
from datetime import date
from .monthly_data import next_month

def segments(report):
    if not isinstance(report,dict) or not isinstance(report.get("months"),list) or not report["months"]:
        raise ValueError("inventory required")
    result=[];excluded=[];previous=None;start=end=None
    for row in report["months"]:
        month=date.fromisoformat(row["month"])
        if month.day!=1 or previous is not None and next_month(previous)!=month:
            raise ValueError("inventory has unexplained month gap")
        previous=month
        if row["status"]=="VERIFIED":
            if not isinstance(row.get("dataset_id"),str) or len(row["dataset_id"])!=64 or row["candles"]!=(next_month(month)-month).days*24:
                raise ValueError("invalid inventory record")
            start=start or month;end=month
        elif row["status"] in ("REJECTED","MISSING") and row["candles"]==0 and row.get("reason"):
            if start: result.append((start,end));start=end=None
            excluded.append({"month":month.isoformat(),"reason":row["reason"]})
        else: raise ValueError("unknown inventory status")
    if start: result.append((start,end))
    return {"segments":tuple(result),"exclusions":tuple(excluded),"status":"SEGMENTED_ONLY" if excluded else "CONTIGUOUS"}
